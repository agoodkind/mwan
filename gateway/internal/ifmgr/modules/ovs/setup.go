package ovs

// ifmgr invokes Setup after the OVS module loads settings and binds any lease
// values. Bridge startup and rule updates use independent deadlines.

import (
	"context"
	"time"

	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

// Setup configures an OVS bridge, its ports, and its OpenFlow rules.
//
// After ovs-vswitchd assigns ports, Setup replaces mwan's rules and groups
// in one OpenFlow bundle. Other controllers retain their rules.
//
// A bucket gated by healthy-connection "wan-a" stays out of its group while
// the probe reports that the connection is down.
//
//	health := map[string]wanstate.MemberHealth{"wan-a": {Verdict: wanstate.HealthUnhealthy}}
//	if err := ovs.Setup(ctx, settings, health); err != nil {
//		return fmt.Errorf("configure bridge %s: %w", settings.Bridge, err)
//	}
func Setup(
	parent context.Context,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
) error {
	return setupWithInstaller(parent, config, health, installOpenFlow)
}

type ruleInstaller func(
	context.Context,
	databaseClient,
	ovsconfig.Config,
	map[string]wanstate.MemberHealth,
) error

func setupWithInstaller(
	parent context.Context,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	install ruleInstaller,
) error {
	if health == nil && hasConditions(config) {
		return errHealthStore
	}

	timeout := time.Duration(config.TimeoutMillis) * time.Millisecond
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	database, err := connect(ctx, config.Socket)
	if err != nil {
		return err
	}
	defer database.Close()

	change, err := prepareMTUChange(ctx, database, config)
	if err != nil {
		return err
	}

	if change != nil {
		if err := change.guard.block(ctx); err != nil {
			return change.cancel(parent, database, timeout, err)
		}
	}

	err = reconcileBridge(ctx, database, config)
	if err == nil && config.OpenFlow != nil {
		update, cancelUpdate := context.WithTimeout(
			parent,
			time.Duration(config.OpenFlow.UpdateTimeoutMillis)*time.Millisecond,
		)
		defer cancelUpdate()

		err = install(update, database, config, health)
	}

	if change == nil {
		return err
	}

	return change.finish(parent, database, timeout, err)
}
