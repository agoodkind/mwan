//go:build linux && cgo

/*
 * This cgo implementation uses libopenvswitch to parse expressions and check
 * FlowMod messages. It also reports the table references in instructions and
 * bucket actions. For a bucket, it returns the actions in the order OVS would
 * execute them.
 */

#include <config.h>
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include "nx-match.h"
#include "openvswitch/dynamic-string.h"
#include "openvswitch/meta-flow.h"
#include "openvswitch/ofp-actions.h"
#include "openvswitch/ofp-ct.h"
#include "openvswitch/ofp-flow.h"
#include "openvswitch/ofp-match.h"
#include "openvswitch/ofp-msgs.h"
#include "openvswitch/ofp-parse.h"
#include "openvswitch/ofp-port.h"
#include "openvswitch/ofpbuf.h"
#include "packets.h"
#include "text.h"

void mwan_string_free(char *s) { free(s); }

mwan_ports *mwan_ports_new(void) {
    struct ofputil_port_map *ports = xmalloc(sizeof *ports);
    ofputil_port_map_init(ports);
    return (mwan_ports *)ports;
}

const char *mwan_validate_flow(const uint8_t *wire, size_t size) {
    if (!wire || size < sizeof(struct ofp_header)) {
        return ofperr_get_name(OFPERR_OFPBRC_BAD_LEN);
    }
    const struct ofp_header *oh = (const struct ofp_header *)wire;
    size_t length = ntohs(oh->length);
    if (length < sizeof(struct ofp_header) || length != size) {
        return ofperr_get_name(OFPERR_OFPBRC_BAD_LEN);
    }
    struct ofputil_flow_mod flow;
    struct ofpbuf actions;
    ofpbuf_init(&actions, 128);
    enum ofperr error = ofputil_decode_flow_mod(&flow, oh, OFPUTIL_P_OF15_OXM,
                                                NULL, NULL, &actions, OFPP_MAX, 255);
    if (!error) {
        minimatch_destroy(&flow.match);
    }
    ofpbuf_uninit(&actions);
    return error ? ofperr_get_name(error) : NULL;
}

void mwan_ports_free(mwan_ports *ports) {
    ofputil_port_map_destroy((struct ofputil_port_map *)ports);
    free(ports);
}

int mwan_port_add(mwan_ports *ports, uint32_t number, const char *name) {
    ofp_port_t port;
    int error = ofputil_port_from_ofp11(htonl(number), &port);
    if (!error) {
        ofputil_port_map_put((struct ofputil_port_map *)ports, port, name);
    }
    return error;
}

static char *parse_match(const char *text, const struct ofputil_port_map *ports,
                         struct match *match, enum ofputil_protocol *protocols) {
    struct ofputil_flow_mod fm;
    char *error = parse_ofp_str(&fm, -1, text, ports, NULL, protocols);
    if (!error) {
        minimatch_expand(&fm.match, match);
        minimatch_destroy(&fm.match);
    }
    return error;
}

static const struct mf_field *protocol_alias_field(const struct mf_field *field,
                                                   const char *name, const struct flow *flow) {
    ovs_be16 ethertype = get_dl_type(flow);
    bool alias = field->extra_name && !strcmp(name, field->extra_name);
    if (ethertype == htons(ETH_TYPE_ARP) || ethertype == htons(ETH_TYPE_RARP)) {
        if (field->id == MFF_IP_PROTO && !strcmp(name, field->name)) {
            return mf_from_id(MFF_ARP_OP);
        }
        if (alias && field->id == MFF_IPV4_SRC) {
            return mf_from_id(MFF_ARP_SPA);
        }
        if (alias && field->id == MFF_IPV4_DST) {
            return mf_from_id(MFF_ARP_TPA);
        }
    }
    if (!alias || (field->id != MFF_TCP_SRC && field->id != MFF_TCP_DST)) {
        return field;
    }

    bool source = field->id == MFF_TCP_SRC;
    switch (flow->nw_proto) {
    case IPPROTO_UDP:
        return mf_from_id(source ? MFF_UDP_SRC : MFF_UDP_DST);
    case IPPROTO_SCTP:
        return mf_from_id(source ? MFF_SCTP_SRC : MFF_SCTP_DST);
    case IPPROTO_ICMP:
        return mf_from_id(source ? MFF_ICMPV4_TYPE : MFF_ICMPV4_CODE);
    case IPPROTO_ICMPV6:
        return mf_from_id(source ? MFF_ICMPV6_TYPE : MFF_ICMPV6_CODE);
    default:
        return field;
    }
}

static bool match_implies(const struct match *match, const struct match *predicate) {
    return !flow_wildcards_has_extra(&match->wc, &predicate->wc) &&
           flow_equal_except(&match->flow, &predicate->flow, &predicate->wc);
}

static char *check_field_predicate(const char *name, const struct mf_field *field,
                                   struct match *predicate, const struct match *match) {
    if (!flow_wildcards_is_catchall(&predicate->wc) &&
        !mf_are_match_prereqs_ok(field, match)) {
        return xasprintf("match field %s requires its protocol prerequisites", name);
    }

    match_add_ethernet_prereq(predicate, field);
    if (field->id != MFF_PACKET_TYPE && match_has_default_packet_type(predicate) &&
        match->wc.masks.packet_type) {
        /* OVS only adds the default when the full match lacks a packet type. */
        predicate->flow.packet_type = match->flow.packet_type;
        predicate->wc.masks.packet_type = match->wc.masks.packet_type;
    }
    if (!match_implies(match, predicate)) {
        return xasprintf("match field %s conflicts with the resulting match", name);
    }
    return NULL;
}

static char *check_predicate(const char *name, const char *value, const struct match *match,
                             const struct ofputil_port_map *ports) {
    struct match predicate = MATCH_CATCHALL_INITIALIZER;
    enum ofputil_protocol protocols;
    const struct mf_field *field = mf_from_name(name);
    char *error;
    if (field) {
        field = protocol_alias_field(field, name, &match->flow);
        union mf_value parsed, mask;
        error = mf_parse(field, *value ? value : "0/0", ports, &parsed, &mask);
        if (error) {
            return error;
        }
        mf_set(field, &parsed, &mask, &predicate, &error);
        return error ? error : check_field_predicate(name, field, &predicate, match);
    }

    if (strchr(name, '[')) {
        struct mf_subfield subfield;
        error = mf_parse_subfield(&subfield, name);
        if (error) {
            return error;
        }
        char *text = xasprintf("%s(%s)", name, value);
        error = parse_match(text, ports, &predicate, &protocols);
        free(text);
        return error ? error : check_field_predicate(name, subfield.field, &predicate, match);
    }

    error = parse_match(name, ports, &predicate, &protocols);
    if (error || flow_wildcards_is_catchall(&predicate.wc)) {
        free(error);
        return xasprintf("expected a packet match field or protocol, got %s", name);
    }
    if (*value) {
        return xasprintf("protocol shorthand %s does not take a value", name);
    }
    if (!match_implies(match, &predicate)) {
        return xasprintf("protocol shorthand %s conflicts with the resulting match", name);
    }
    return NULL;
}

static char *encode_match(const char *text, const struct ofputil_port_map *ports,
                          enum ofputil_protocol *protocols, struct ofpbuf *wire) {
    struct match match, encoded;
    char *error = parse_match(text, ports, &match, protocols);
    if (error || !(*protocols & OFPUTIL_P_OF15_OXM)) {
        return error;
    }

    /* Check predicates against the bytes OVS will decode from the FlowMod. */
    oxm_put_raw(wire, &match, OFP15_VERSION);
    enum ofperr status = oxm_decode_match(wire->data, wire->size, false, NULL, NULL, &encoded);
    if (status) {
        return xasprintf("cannot decode OpenFlow match (%s)", ofperr_to_string(status));
    }

    /* An absent VLAN header leaves every bit of its TCI zero. */
    for (int i = 0; i < FLOW_MAX_VLAN_HEADERS; i++) {
        if (!encoded.flow.vlans[i].tci && (encoded.wc.masks.vlans[i].tci & htons(VLAN_CFI))) {
            match_set_dl_vlan(&encoded, htons(OFP10_VLAN_NONE), i);
        }
    }

    char *copy = xstrdup(text);
    char *cursor = copy, *name, *value;
    while (ofputil_parse_key_value(&cursor, &name, &value)) {
        error = check_predicate(name, value, &encoded, ports);
        if (error) {
            break;
        }
    }
    free(copy);
    if (error) {
        return error;
    }
    struct match normalized = match;
    ofputil_normalize_match_quiet(&normalized);
    if (!match_equal(&match, &normalized)) {
        return xstrdup("match contains fields without their protocol prerequisites");
    }
    return NULL;
}

static bool execute_bucket_actions(struct ofpbuf *ordered, const struct ofpbuf *actions) {
    ofpacts_execute_action_set(ordered, actions);
    /* OVS copies each retained top-level action verbatim at most once. */
    return ordered->size == actions->size;
}

static char *check_bucket_actions(const struct ofpbuf *actions,
                                  const struct ofputil_port_map *ports) {
    struct ofpbuf ordered;
    ofpbuf_init(&ordered, actions->size);
    bool all_retained = execute_bucket_actions(&ordered, actions);
    char *error = NULL;
    if (!all_retained) {
        error = xstrdup("OVS bucket action set omits configured actions");
    } else if (!ofpacts_equal(ordered.data, ordered.size, actions->data, actions->size)) {
        struct ds formatted = DS_EMPTY_INITIALIZER;
        struct ofpact_format_params fp = {
            .port_map = ports,
            .s = &formatted,
        };
        ofpacts_format(ordered.data, ordered.size, &fp);
        error = xasprintf("OVS bucket action set runs actions in order %s", ds_cstr(&formatted));
        ds_destroy(&formatted);
    }
    ofpbuf_uninit(&ordered);
    return error;
}

static char *check_group_ids(const struct ofpbuf *actions, uint32_t max_group_id) {
    const struct ofpact_group *group;
    OFPACT_FOR_EACH_TYPE_FLATTENED(group, GROUP, actions->data, actions->size) {
        if (!group->group_id || group->group_id > max_group_id) {
            return xstrdup("group action requires a configured logical group ID");
        }
    }
    return NULL;
}

static void namespace_groups(struct ofpbuf *actions, uint32_t group_namespace) {
    struct ofpact_group *group;
    OFPACT_FOR_EACH_TYPE_FLATTENED(group, GROUP, actions->data, actions->size) {
        group->group_id |= group_namespace;
    }
}

struct mwan_wire mwan_parse(const mwan_ports *ports, int kind, const char *text,
                            uint32_t group_namespace, uint32_t max_group_id) {
    struct ofpbuf wire;
    enum ofputil_protocol protocols = OFPUTIL_P_ANY;
    ofpbuf_init(&wire, 128);
    char *error;
    if (kind == 0) {
        error = encode_match(text, (const struct ofputil_port_map *)ports, &protocols, &wire);
    } else {
        struct ofpbuf actions;
        ofpbuf_init(&actions, 128);
        struct ofpact_parse_params params = {
            .port_map = (struct ofputil_port_map *)ports, .ofpacts = &actions, .usable_protocols = &protocols,
        };
        if (kind == 1) {
            error = ofpacts_parse_instructions(text, &params);
        } else {
            error = ofpacts_parse_actions(text, &params);
        }
        if (!error) {
            error = check_group_ids(&actions, max_group_id);
        }
        if (!error && kind != 1) {
            error = check_bucket_actions(&actions, (const struct ofputil_port_map *)ports);
        }
        if (!error) {
            namespace_groups(&actions, group_namespace);
        }
        if (!error && (protocols & OFPUTIL_P_OF15_OXM)) {
            if (kind == 1) {
                ofpacts_put_openflow_instructions(actions.data, actions.size, &wire, OFP15_VERSION);
            } else {
                ofpacts_put_openflow_actions(actions.data, actions.size, &wire, OFP15_VERSION);
            }
        }
        ofpbuf_uninit(&actions);
    }
    if (!error && !(protocols & OFPUTIL_P_OF15_OXM)) {
        error = xstrdup("expression is incompatible with OpenFlow 1.5");
    }
    struct mwan_wire result = {.error = error};
    if (!result.error) {
        result.size = wire.size;
        result.data = ofpbuf_steal_data(&wire);
    }
    ofpbuf_uninit(&wire);
    return result;
}

static enum ofperr decode_actions(const uint8_t *data, size_t size, int actions,
                                  struct ofpbuf *unpacked) {
    struct ofpbuf wire;
    ofpbuf_use_const(&wire, data, size);
    return actions
        ? ofpacts_pull_openflow_actions(&wire, size, OFP15_VERSION, NULL, NULL, unpacked)
        : ofpacts_pull_openflow_instructions(&wire, size, OFP15_VERSION, NULL, NULL, unpacked);
}

const char *mwan_find_group(const uint8_t *data, size_t size, const uint32_t *groups,
                            size_t group_count, uint32_t *match) {
    struct ofpbuf unpacked;
    ofpbuf_init(&unpacked, size);
    enum ofperr error = decode_actions(data, size, 0, &unpacked);
    if (!error) {
        for (size_t i = 0; i < group_count; i++) {
            if (ofpacts_output_to_group(unpacked.data, unpacked.size, groups[i])) {
                *match = groups[i];
                break;
            }
        }
    }
    ofpbuf_uninit(&unpacked);
    return error ? ofperr_get_name(error) : NULL;
}

struct mwan_wire mwan_inspect(const uint8_t *data, size_t size, int actions, uint8_t *tables) {
    struct ofpbuf unpacked, ordered, encoded;
    struct mwan_wire result = {0};
    ofpbuf_init(&unpacked, size);
    enum ofperr error = decode_actions(data, size, actions, &unpacked);
    if (error) {
        result.error = xstrdup(ofperr_get_name(error));
    } else {
        const struct ofpact *a;
        OFPACT_FOR_EACH_FLATTENED(a, unpacked.data, unpacked.size) {
            switch (a->type) {
            case OFPACT_GOTO_TABLE:
                tables[ofpact_get_GOTO_TABLE(a)->table_id] = 1;
                break;
            case OFPACT_RESUBMIT: {
                uint8_t table_id = ofpact_get_RESUBMIT(a)->table_id;
                if (table_id != OFPTT_ALL) {
                    tables[table_id] = 1;
                }
                break;
            }
            case OFPACT_LEARN:
                tables[ofpact_get_LEARN(a)->table_id] = 1;
                break;
            case OFPACT_CT: {
                uint8_t recirc_table = ofpact_get_CT(a)->recirc_table;
                if (recirc_table != OFPTT_ALL) {
                    tables[recirc_table] = 1;
                }
                break;
            }
            default:
                break;
            }
        }
        if (actions) {
            ofpbuf_init(&ordered, size);
            ofpbuf_init(&encoded, size);
            execute_bucket_actions(&ordered, &unpacked);
            OFPACT_FOR_EACH_FLATTENED(a, ordered.data, ordered.size) {
                if (a->type == OFPACT_RESUBMIT && ofpact_get_RESUBMIT(a)->table_id == OFPTT_ALL) {
                    result.current_table = 1;
                } else if (a->type == OFPACT_GROUP) {
                    result.has_group = 1;
                    result.target_group = ofpact_get_GROUP(a)->group_id;
                }
            }
            ofpacts_put_openflow_actions(ordered.data, ordered.size, &encoded, OFP15_VERSION);
            result.size = encoded.size;
            result.data = ofpbuf_steal_data(&encoded);
            ofpbuf_uninit(&encoded);
            ofpbuf_uninit(&ordered);
        }
    }
    ofpbuf_uninit(&unpacked);
    return result;
}

void mwan_ct_nat_free(struct mwan_ct_nat *entries) { free(entries); }

struct mwan_wire mwan_encode_ct_flush(uint16_t zone, int is_ipv6,
                                      const uint8_t *addr, int match_reply_dst) {
    struct mwan_wire result = {0};
    if (!addr) {
        result.error = xstrdup("CT flush address is missing");
        return result;
    }

    struct ofp_ct_match match;
    memset(&match, 0, sizeof match);

    struct in6_addr target;
    memset(&target, 0, sizeof target);
    if (is_ipv6) {
        match.l3_type = AF_INET6;
        memcpy(&target, addr, sizeof target);
    } else {
        match.l3_type = AF_INET;
        ovs_be32 ip4;
        memcpy(&ip4, addr, sizeof ip4);
        in6_addr_set_mapped_ipv4(&target, ip4);
    }

    if (match_reply_dst) {
        match.tuple_reply.dst = target;
    } else {
        match.tuple_orig.dst = target;
    }

    uint16_t zone_id = zone;
    struct ofpbuf *msg = ofp_ct_match_encode(&match, &zone_id, OFP15_VERSION);
    if (!msg) {
        result.error = xstrdup("failed to encode NXT_CT_FLUSH");
        return result;
    }

    ofpmsg_update_length(msg);
    result.size = msg->size;
    result.data = ofpbuf_steal_data(msg);
    ofpbuf_delete(msg);
    return result;
}

struct mwan_ct_nat_list mwan_extract_ct_nat(const uint8_t *data, size_t size, int actions) {
    struct mwan_ct_nat_list result = {0};
    if (!data || size == 0) {
        return result;
    }

    struct ofpbuf unpacked;
    ofpbuf_init(&unpacked, size);
    enum ofperr error = decode_actions(data, size, actions, &unpacked);
    if (error) {
        result.error = xstrdup(ofperr_get_name(error));
        ofpbuf_uninit(&unpacked);
        return result;
    }

    size_t capacity = 0;
    const struct ofpact *a;
    OFPACT_FOR_EACH_FLATTENED(a, unpacked.data, unpacked.size) {
        if (a->type != OFPACT_CT) {
            continue;
        }
        const struct ofpact_conntrack *oc = ofpact_get_CT(a);
        if (oc->zone_src.field != NULL) {
            continue;
        }

        const struct ofpact *inner;
        OFPACT_FOR_EACH(inner, oc->actions, ofpact_ct_get_action_len(oc)) {
            if (inner->type != OFPACT_NAT) {
                continue;
            }
            const struct ofpact_nat *nat = ofpact_get_NAT(inner);
            if ((nat->flags & (NX_NAT_F_SRC | NX_NAT_F_DST)) == 0) {
                continue;
            }
            if (nat->range_af != AF_INET && nat->range_af != AF_INET6) {
                continue;
            }

            if (result.count == capacity) {
                capacity = capacity ? capacity * 2 : 4;
                result.entries = xrealloc(result.entries, capacity * sizeof *result.entries);
            }

            struct mwan_ct_nat *entry = &result.entries[result.count++];
            memset(entry, 0, sizeof *entry);
            entry->zone = oc->zone_imm;
            entry->is_snat = (nat->flags & NX_NAT_F_SRC) ? 1 : 0;
            if (nat->range_af == AF_INET) {
                entry->is_ipv6 = 0;
                memcpy(entry->addr_min, &nat->range.addr.ipv4.min, 4);
                if (nat->range.addr.ipv4.max != 0) {
                    memcpy(entry->addr_max, &nat->range.addr.ipv4.max, 4);
                } else {
                    memcpy(entry->addr_max, &nat->range.addr.ipv4.min, 4);
                }
            } else {
                entry->is_ipv6 = 1;
                memcpy(entry->addr_min, &nat->range.addr.ipv6.min, 16);
                if (!ipv6_is_zero(&nat->range.addr.ipv6.max)) {
                    memcpy(entry->addr_max, &nat->range.addr.ipv6.max, 16);
                } else {
                    memcpy(entry->addr_max, &nat->range.addr.ipv6.min, 16);
                }
            }
        }
    }

    ofpbuf_uninit(&unpacked);
    return result;
}

void mwan_learn_free(struct mwan_learn_target *entries) { free(entries); }

struct mwan_learn_list mwan_extract_delete_learned(const uint8_t *data, size_t size) {
    struct mwan_learn_list result = {0};
    if (!data || size == 0) {
        return result;
    }

    struct ofpbuf unpacked;
    ofpbuf_init(&unpacked, size);
    enum ofperr error = decode_actions(data, size, 0, &unpacked);
    if (error) {
        result.error = xstrdup(ofperr_get_name(error));
        ofpbuf_uninit(&unpacked);
        return result;
    }

    size_t capacity = 0;
    const struct ofpact *a;
    OFPACT_FOR_EACH_FLATTENED(a, unpacked.data, unpacked.size) {
        if (a->type != OFPACT_LEARN) {
            continue;
        }
        const struct ofpact_learn *learn = ofpact_get_LEARN(a);
        if ((learn->flags & NX_LEARN_F_DELETE_LEARNED) == 0) {
            continue;
        }

        if (result.count == capacity) {
            capacity = capacity ? capacity * 2 : 4;
            result.entries = xrealloc(result.entries, capacity * sizeof *result.entries);
        }

        struct mwan_learn_target *entry = &result.entries[result.count++];
        entry->table_id = learn->table_id;
        entry->cookie = ntohll(learn->cookie);
    }

    ofpbuf_uninit(&unpacked);
    return result;
}
