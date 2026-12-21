package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/checks"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/wanconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
	"goodkind.io/mwan/daemon/internal/yangpub"
)

func assertEmptyClientPresence(t *testing.T, exported []byte) {
	t.Helper()
	var tree struct {
		Interfaces struct {
			Interface []struct {
				Name string                     `json:"name"`
				IPv4 map[string]json.RawMessage `json:"ietf-ip:ipv4"`
				IPv6 map[string]json.RawMessage `json:"ietf-ip:ipv6"`
			} `json:"interface"`
		} `json:"ietf-interfaces:interfaces"`
	}
	if err := json.Unmarshal(exported, &tree); err != nil {
		t.Fatalf("decode served interfaces: %v", err)
	}

	for _, entry := range tree.Interfaces.Interface {
		if entry.Name != "enmwanbr0" {
			continue
		}

		if _, present := entry.IPv4["goodkind-mwan-steering:dhcpv4"]; !present {
			t.Fatal("empty DHCPv4 presence container was not published")
		}

		if _, present := entry.IPv6["goodkind-mwan-steering:dhcpv6-client"]; !present {
			t.Fatal("empty DHCPv6 presence container was not published")
		}

		return
	}

	t.Fatal("internal interface was not published")
}

// Run this test serially. Sysrepo reads its repository directory from the process
// environment.
func TestPublishedTreeRoundTripsThroughSysrepo(t *testing.T) {
	documents, err := filepath.Glob(networkInstanceGlob)
	if err != nil {
		t.Fatalf("glob network documents: %v", err)
	}

	if len(documents) == 0 {
		t.Fatalf("no network document matches %s", networkInstanceGlob)
	}

	sharedLabel := modifiedNetwork(
		t,
		networkReplacement{
			old: `"name": "enwebpass0",`,
			new: `"name": "enwebpass0", "goodkind-mwan-steering:connection-id": "sonic-a",`,
		},
		networkReplacement{
			old: `"name": "enatt0",`,
			new: `"name": "enatt0", "goodkind-mwan-steering:connection-id": "sonic-b",`,
		},
		networkReplacement{old: `"name": "att",`, new: `"name": "webpass",`},
		networkReplacement{
			old: `"connection-id": "att"`,
			new: `"connection-id": "sonic-b"`,
		},
		networkReplacement{
			old: `"connection-id": "att"`,
			new: `"connection-id": "sonic-b"`,
		},
	)
	intentRoundtrip := modifiedNetwork(
		t,
		networkReplacement{
			old: `{ "name": "enmwanbr0", "type": "iana-if-type:other" }`,
			new: `{ "name": "enmwanbr0", "type": "iana-if-type:other", "ietf-ip:ipv4": { "goodkind-mwan-steering:dhcpv4": {} }, "ietf-ip:ipv6": { "goodkind-mwan-steering:dhcpv6-client": {}, "goodkind-mwan-steering:forwarding-address": [{ "address": "2001:db8:1::9" }] } }`,
		},
		networkReplacement{
			old: `{ "name": "enmgmt0", "type": "iana-if-type:other" }`,
			new: `{ "name": "enmgmt0", "type": "iana-if-type:other", "ietf-ip:ipv6": { "goodkind-mwan-steering:dhcpv6-client": { "address-iaid": 123, "prefix-iaid": 456 } } }`,
		},
	)
	documents = append(documents, intentRoundtrip)
	documents = append(documents, sharedLabel)
	schemaDir := networkSchemaDirForTest(t)
	flags := checks.SelftestOptions{
		Repository: filepath.Join(t.TempDir(), "repository"),
		ModelsDir:  selftestModelsDir(t),
	}
	log := slog.Default()
	ctx, cancel := context.WithTimeout(context.Background(), checks.SelftestTimeout)
	defer cancel()

	if err := checks.WithPrivateRepository(
		ctx,
		log,
		flags,
		func(reader yangpub.Publisher) {
			daemon, err := yangpub.New(log)
			if err != nil {
				t.Fatalf("daemon connection: %v", err)
			}

			defer func() { _ = daemon.Close() }()

			for _, document := range documents {
				t.Run(
					filepath.Base(document),
					func(t *testing.T) {
						items := servedConfigItems(t, document, schemaDir)
						replacer := runningReplacer{pub: daemon}
						if err := replacer.ReplaceConfig(
							ctx,
							wanconfig.OwnedPaths,
							items,
						); err != nil {
							t.Fatalf("publish %s: %v", document, err)
						}

						exported, found, err := reader.ExportJSON(
							ctx,
							yangpub.DatastoreRunning,
							"/ietf-interfaces:*",
						)
						if err != nil {
							t.Fatalf("read running interfaces: %v", err)
						}

						if !found {
							t.Fatal("read running interfaces: nothing served")
						}

						raw, err := os.ReadFile(document)
						if err != nil {
							t.Fatalf("read %s: %v", document, err)
						}

						inFile := flattenNetworkJSON(t, raw)
						served := withoutServedOnlyPairs(
							flattenNetworkJSON(t, []byte(exported)),
							inFile,
						)
						compareLeafSets(t, inFile, served)
						want, got := addressMappingLeaves(inFile), addressMappingLeaves(served)
						if !slices.Equal(want, got) {
							t.Fatalf("served address mappings = %v, want %v", got, want)
						}

						if document == intentRoundtrip {
							assertEmptyClientPresence(t, []byte(exported))
						}
					},
				)
			}

			exportedNAT, foundNAT, err := reader.ExportJSON(
				ctx,
				yangpub.DatastoreRunning,
				"/ietf-nat:*",
			)
			if err != nil || !foundNAT {
				t.Fatalf("read shared-label NAT instances: found=%v err=%v", foundNAT, err)
			}

			if !strings.Contains(exportedNAT, `sonic-a/ipv4`) ||
				!strings.Contains(exportedNAT, `sonic-a/ipv6`) {
				t.Fatalf("shared-label NAT identities are missing: %s", exportedNAT)
			}

			gateway := checks.SelftestGateway()
			readIDs := func() map[string]uint32 {
				t.Helper()
				if err := wanconfig.Publish(
					ctx,
					log,
					runningReplacer{pub: daemon},
					gateway,
				); err != nil {
					t.Fatalf("publish translation identities: %v", err)
				}

				exported, found, err := reader.ExportJSON(
					ctx,
					yangpub.DatastoreRunning,
					"/ietf-nat:*",
				)
				if err != nil || !found {
					t.Fatalf("read NAT instances: found=%v err=%v", found, err)
				}

				var tree struct {
					NAT struct {
						Instances struct {
							Instance []struct {
								ID   uint32 `json:"id"`
								Name string `json:"name"`
							} `json:"instance"`
						} `json:"instances"`
					} `json:"ietf-nat:nat"`
				}
				if err := json.Unmarshal([]byte(exported), &tree); err != nil {
					t.Fatalf("decode NAT instances: %v", err)
				}

				ids := make(map[string]uint32)

				for _, instance := range tree.NAT.Instances.Instance {
					ids[instance.Name] = instance.ID
				}

				return ids
			}
			initial := readIDs()
			if len(initial) != 2 {
				t.Fatalf("initial NAT instances = %v, want one per translated family", initial)
			}

			other := gateway.Members[0]
			other.Name, other.Iface = "another", "enanother0"
			other.TableID, other.FwMark = 200, 2
			other.TranslationIDV4 = wanconfig.TranslationInstanceID(other.Name, "ipv4")
			other.TranslationIDV6 = wanconfig.TranslationInstanceID(other.Name, "ipv6")
			otherConnection := gateway.Connections[len(gateway.Connections)-1]
			otherConnection.ID, otherConnection.Name = "another", other.Iface
			gateway.Connections = append(gateway.Connections, otherConnection)

			original := gateway.Members[0]
			for _, members := range [][]wanconfig.Member{
				{other, original},
				{original, other},
				{original},
			} {
				gateway.Members = members
				current := readIDs()

				for name, id := range initial {
					if current[name] != id {
						t.Fatalf("NAT identity %s changed from %d to %d", name, id, current[name])
					}
				}
			}

			t.Run(
				"IPv6 masquerade operational state",
				func(t *testing.T) {
					gateway.Members[0].TranslationV6 = &config.IPv6Translation{
						Mode: config.TranslationMasquerade,
					}
					if err := wanconfig.Publish(
						ctx,
						log,
						runningReplacer{pub: daemon},
						gateway,
					); err != nil {
						t.Fatalf("publish masquerade: %v", err)
					}

					for _, module := range publishedModules {
						if err := daemon.OwnModule(ctx, module); err != nil {
							t.Fatal(err)
						}
					}

					store := checks.SelftestStore()
					store.SetTranslation(map[string]wanstate.MemberTranslation{
						"example": {
							V4: wanstate.FamilyTranslation{
								Mode:  string(config.TranslationNAPT44),
								Ready: true,
							},
							V6: wanstate.FamilyTranslation{
								Mode:  string(config.TranslationMasquerade),
								Ready: true,
							},
						},
					})
					if err := registerLiveStateProviders(
						ctx,
						log,
						daemon,
						store,
						gateway,
						nil,
					); err != nil {
						t.Fatal(err)
					}

					interfaces, found, err := reader.ExportJSON(
						ctx,
						yangpub.DatastoreOperational,
						"/ietf-interfaces:*",
					)
					if err != nil || !found {
						t.Fatalf("read operational interfaces: found=%v err=%v", found, err)
					}

					var tree struct {
						Interfaces struct {
							Interface []struct {
								Name string `json:"name"`
								IPv6 struct {
									Translation struct {
										Mode  string `json:"mode"`
										State struct {
											Ready bool `json:"ready"`
										} `json:"state"`
									} `json:"goodkind-mwan-steering:translation"`
								} `json:"ietf-ip:ipv6"`
							} `json:"interface"`
						} `json:"ietf-interfaces:interfaces"`
					}
					if err := json.Unmarshal([]byte(interfaces), &tree); err != nil {
						t.Fatal(err)
					}

					matched := false

					for _, entry := range tree.Interfaces.Interface {
						if entry.Name == gateway.Members[0].Iface {
							matched = entry.IPv6.Translation.Mode == "masquerade" &&
								entry.IPv6.Translation.State.Ready
						}
					}

					if !matched {
						t.Fatalf(
							"operational IPv6 masquerade and readiness missing: %s",
							interfaces,
						)
					}

					nat, found, err := reader.ExportJSON(
						ctx,
						yangpub.DatastoreOperational,
						"/ietf-nat:*",
					)
					if err != nil || !found {
						t.Fatalf("read operational NAT: found=%v err=%v", found, err)
					}

					var natTree struct {
						NAT struct {
							Instances struct {
								Instance []struct {
									ID   uint32 `json:"id"`
									Name string `json:"name"`
								} `json:"instance"`
							} `json:"instances"`
						} `json:"ietf-nat:nat"`
					}
					if err := json.Unmarshal([]byte(nat), &natTree); err != nil {
						t.Fatal(err)
					}

					instances := natTree.NAT.Instances.Instance
					if len(instances) != 1 || instances[0].Name != "example/ipv4" ||
						instances[0].ID != gateway.Members[0].TranslationIDV4 {
						t.Fatalf("unexpected NAT instances: %s", nat)
					}
				},
			)
		},
	); err != nil {
		t.Fatalf("open private repository: %v", err)
	}
}

func addressMappingLeaves(pairs []leafPair) []leafPair {
	var mappings []leafPair

	for _, pair := range pairs {
		if strings.Contains(pair.path, "/nptv6/address-mapping[") {
			mappings = append(mappings, pair)
		}
	}

	return mappings
}

func TestWanconfigSelftest_PrivateRepository(t *testing.T) {
	modelsDir := selftestModelsDir(t)

	root := t.TempDir()
	repository := filepath.Join(root, "etc", "sysrepo")
	command := exec.CommandContext(
		t.Context(),
		BuildTestBinary(t),
		"wanconfig-selftest",
		"--repository",
		repository,
		"--models-dir",
		modelsDir,
	)
	command.Env = append(
		os.Environ(),
		"SYSREPO_REPOSITORY_PATH=/prior/repository",
		"SYSREPO_SHM_PREFIX=priorprefix",
	)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("private selftest failed: %v: %s", err, output)
	}

	leftovers, err := filepath.Glob(
		filepath.Join(checks.SysrepoSHMDir, fmt.Sprintf("mwanselftest%d*", command.Process.Pid)),
	)
	if err != nil {
		t.Fatalf("list shared memory: %v", err)
	}

	if len(leftovers) != 0 {
		t.Fatalf("private selftest left shared memory segments: %v", leftovers)
	}
}

const minNetworkDocument = "../../yang/instances/network-min.json"

type networkReplacement struct {
	old string
	new string
}

func modifiedNetwork(t *testing.T, replacements ...networkReplacement) string {
	t.Helper()
	body, err := os.ReadFile(minNetworkDocument)
	if err != nil {
		t.Fatalf("read %s: %v", minNetworkDocument, err)
	}

	mutated := string(body)

	for _, replacement := range replacements {
		updated := strings.Replace(mutated, replacement.old, replacement.new, 1)
		if updated == mutated {
			t.Fatalf("network document omits %q", replacement.old)
		}

		mutated = updated
	}

	path := filepath.Join(t.TempDir(), "network.json")
	if err := os.WriteFile(path, []byte(mutated), 0o600); err != nil {
		t.Fatalf("write document: %v", err)
	}

	return path
}

func quietLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func TestSurfaceNotifier_RendersTheNotifications(t *testing.T) {
	t.Parallel()
	notifier := newSurfaceNotifier(quietLogger(), liveTestGateway())

	notifier.HealthTransition("att", wanstate.HealthHealthy, wanstate.HealthUnhealthy)
	notifier.TierChange(0, 1)

	health := <-notifier.queue
	if health.path != "/goodkind-mwan-steering:health-transition" {
		t.Fatalf("health path = %s", health.path)
	}

	wantHealth := map[string]string{
		"interface":       "enatt0",
		"health":          "unhealthy",
		"previous-health": "healthy",
	}
	assertItems(t, health, wantHealth)

	tier := <-notifier.queue
	if tier.path != "/goodkind-mwan-steering:tier-change" {
		t.Fatalf("tier path = %s", tier.path)
	}

	assertItems(t, tier, map[string]string{"active-tier": "1", "previous-tier": "0"})
}

func TestSurfaceObserverRemovalPreservesNewRegistration(t *testing.T) {
	t.Parallel()
	store := wanstate.New()
	oldNotifier := newSurfaceNotifier(quietLogger(), liveTestGateway())
	currentNotifier := newSurfaceNotifier(quietLogger(), liveTestGateway())
	removeOld := store.Observe(oldNotifier)
	removeCurrent := store.Observe(currentNotifier)

	removeOld()
	store.NotifyHealthTransition("att", wanstate.HealthHealthy, wanstate.HealthUnhealthy)
	if len(oldNotifier.queue) != 0 || len(currentNotifier.queue) != 1 {
		t.Fatalf(
			"observer events: old=%d current=%d",
			len(oldNotifier.queue),
			len(currentNotifier.queue),
		)
	}

	removeCurrent()
	store.NotifyHealthTransition("att", wanstate.HealthUnhealthy, wanstate.HealthHealthy)
	if len(currentNotifier.queue) != 1 {
		t.Fatalf("removed observer received %d events", len(currentNotifier.queue))
	}
}

func assertItems(t *testing.T, event surfaceEvent, want map[string]string) {
	t.Helper()
	got := map[string]string{}

	for _, item := range event.items {
		got[item.Path] = item.Value
	}

	if len(got) != len(want) {
		t.Fatalf("items = %v, want %v", got, want)
	}

	for leaf, value := range want {
		if got[leaf] != value {
			t.Fatalf("leaf %s = %q, want %q", leaf, got[leaf], value)
		}
	}
}

// Block one notification send until the test releases it.
type blockingNotifier struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingNotifier) SendNotification(_ context.Context, _ string, _ []yangpub.Item) error {
	close(b.entered)
	<-b.release

	return nil
}

func (b *blockingNotifier) SubscribeNotifications(
	_ context.Context,
	_ string,
	_ yangpub.NotificationFunc,
) error {
	return nil
}

// Wait for the sender before closing its sysrepo connection. A native send may still use
// it.
func TestStartNotifierSender_DoneWaitsForTheInFlightSend(t *testing.T) {
	t.Parallel()
	notifier := newSurfaceNotifier(quietLogger(), liveTestGateway())
	binding := &blockingNotifier{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := startNotifierSender(ctx, quietLogger(), notifier, binding)

	notifier.TierChange(0, 1)
	<-binding.entered
	cancel()
	select {
	case <-done:
		t.Fatal("done closed while the send was still inside the binding")
	case <-time.After(50 * time.Millisecond):
	}

	close(binding.release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("done never closed after the send returned")
	}
}

func TestSurfaceNotifier_UnknownMemberAndFullQueue(t *testing.T) {
	t.Parallel()
	notifier := newSurfaceNotifier(quietLogger(), liveTestGateway())

	notifier.HealthTransition("stranger", wanstate.HealthHealthy, wanstate.HealthUnhealthy)
	if len(notifier.queue) != 0 {
		t.Fatalf("unknown member queued %d events", len(notifier.queue))
	}

	for range notifyQueueDepth + 3 {
		notifier.TierChange(0, 1)
	}

	if len(notifier.queue) != notifyQueueDepth {
		t.Fatalf("queue holds %d events, want the cap %d", len(notifier.queue), notifyQueueDepth)
	}
}

const testBinaryBuildTimeout = 5 * time.Minute

var testBinary struct {
	build sync.Once
	dir   string
	err   error
}

func BuildTestBinary(t *testing.T) string {
	t.Helper()
	testBinary.build.Do(func() {
		testBinary.dir, testBinary.err = os.MkdirTemp("", "mwan-test-binary-")
		if testBinary.err != nil {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), testBinaryBuildTimeout)
		defer cancel()
		path := filepath.Join(testBinary.dir, "mwan")
		build := exec.CommandContext(ctx, "go", "build", "-o", path, "../../cmd/mwan-daemon")
		if output, err := build.CombinedOutput(); err != nil {
			testBinary.err = fmt.Errorf("go build: %w\n%s", err, output)
		}
	})
	if testBinary.err != nil {
		t.Fatal(testBinary.err)
	}

	return filepath.Join(testBinary.dir, "mwan")
}

func removeTestBinary() error {
	if testBinary.dir == "" {
		return nil
	}

	return os.RemoveAll(testBinary.dir)
}

func runMwanBinary(
	t *testing.T,
	binaryPath string,
	toolDir string,
	configPath string,
	args ...string,
) (string, int) {
	t.Helper()
	command := exec.CommandContext(t.Context(), binaryPath, args...)
	command.Env = append(
		os.Environ(),
		"PATH="+toolDir+string(os.PathListSeparator)+os.Getenv("PATH"),
		"MWAN_CONFIG="+configPath,
	)
	output, err := command.CombinedOutput()
	if err == nil {
		return string(output), 0
	}

	var exitError *exec.ExitError
	if !errors.As(err, &exitError) {
		t.Fatalf("run %v: %v", args, err)
	}

	return string(output), exitError.ExitCode()
}

const versionTestCommit = "0123456789abcdef0123456789abcdef01234567"

func TestVersionReportsTheStampedBuild(t *testing.T) {
	binaryPath := filepath.Join(t.TempDir(), "mwan")
	ldflags := "-X goodkind.io/gklog/version.Commit=" + versionTestCommit +
		" -X goodkind.io/gklog/version.Dirty=false"
	ctx, cancel := context.WithTimeout(t.Context(), testBinaryBuildTimeout)
	defer cancel()
	build := exec.CommandContext(
		ctx,
		"go",
		"build",
		"-ldflags",
		ldflags,
		"-o",
		binaryPath,
		"../../cmd/mwan-daemon",
	)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}

	binary, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatalf("read built binary: %v", err)
	}

	digest := sha256.Sum256(binary)
	binhash := hex.EncodeToString(digest[:])[:12]

	run := exec.CommandContext(t.Context(), binaryPath, "version")
	run.Env = append(os.Environ(), "MWAN_CONFIG="+filepath.Join(t.TempDir(), "absent.toml"))
	var stderr bytes.Buffer
	run.Stderr = &stderr
	stdout, err := run.Output()
	if err != nil {
		t.Fatalf("mwan version: %v\nstderr: %s", err, stderr.String())
	}

	want := fmt.Sprintf(
		"version=%s+%s commit=%s dirty=clean binhash=%s libsysrepo=%s",
		versionTestCommit,
		binhash,
		versionTestCommit,
		binhash,
		linkedSysrepoVersion(),
	)
	if got := strings.TrimSuffix(string(stdout), "\n"); got != want {
		t.Fatalf("mwan version printed\n%q\nwant\n%q", got, want)
	}
}
