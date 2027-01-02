//go:build !linux

package netlink

import (
	"context"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/core/netstate"
)

func StartRuleMonitor(context.Context, *slog.Logger, func(netstate.RuleEvent)) error {
	return fmt.Errorf("policy-rule monitoring requires Linux")
}
