/*
 * Go code uses these C declarations to pass expressions and port numbers to
 * libopenvswitch and read back bytes, errors, and action dependencies.
 *
 *   Go expression and port map -> libopenvswitch -> OpenFlow bytes or error
 */

#include <stddef.h>
#include <stdint.h>

typedef uint8_t mwan_ports;
mwan_ports *mwan_ports_new(void);
void mwan_ports_free(mwan_ports *);
int mwan_port_add(mwan_ports *, uint32_t, const char *);
struct mwan_wire {
    char *error;
    char *data;
    size_t size;
    int current_table;
    uint32_t target_group;
    int has_group;
};
struct mwan_wire mwan_parse(const mwan_ports *, int kind, const char *text,
                            uint32_t group_namespace, uint32_t max_group_id);
const char *mwan_validate_flow(const uint8_t *wire, size_t size);
void mwan_string_free(char *);

struct mwan_wire mwan_inspect(const uint8_t *, size_t, int actions, uint8_t *tables);
const char *mwan_find_group(const uint8_t *, size_t, const uint32_t *groups,
                            size_t group_count, uint32_t *match);

struct mwan_ct_nat {
    uint16_t zone;
    uint8_t is_ipv6;
    uint8_t is_snat;
    uint8_t addr_min[16];
    uint8_t addr_max[16];
};

struct mwan_ct_nat_list {
    char *error;
    struct mwan_ct_nat *entries;
    size_t count;
};

struct mwan_wire mwan_encode_ct_flush(uint16_t zone, int is_ipv6,
                                      const uint8_t *addr, int match_reply_dst);
struct mwan_ct_nat_list mwan_extract_ct_nat(const uint8_t *data, size_t size, int actions);
void mwan_ct_nat_free(struct mwan_ct_nat *entries);

struct mwan_learn_target {
    uint8_t table_id;
    uint64_t cookie;
};

struct mwan_learn_list {
    char *error;
    struct mwan_learn_target *entries;
    size_t count;
};

struct mwan_learn_list mwan_extract_delete_learned(const uint8_t *data, size_t size);
void mwan_learn_free(struct mwan_learn_target *entries);
