package worker

import (
	"context"
	"github.com/enterprise-labs/stream-nids-engine/internal/evidence"
	"github.com/enterprise-labs/stream-nids-engine/internal/flow"
	"github.com/enterprise-labs/stream-nids-engine/internal/packet"
	"log/slog"
	"time"
)

type Retention struct {
	Evidence  evidence.Repository
	Flows     *flow.Table
	Fragments *packet.FragmentAssembler
	Interval  time.Duration
	Logger    *slog.Logger
	Keep      time.Duration
}

func (w *Retention) Run(ctx context.Context) {
	ctx = context.WithoutCancel(ctx)
	if w.Interval <= 0 {
		w.Interval = time.Minute
	}
	ticker := time.NewTicker(w.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			removed, _ := w.Evidence.Prune(ctx, now.Add(-w.Keep))
			flows := w.Flows.Sweep(now)
			frags := w.Fragments.Sweep(now)
			if w.Logger != nil {
				w.Logger.Info("retention sweep", "findings_removed", removed, "flows_removed", flows, "fragments_removed", frags)
			}
		}
	}
}
