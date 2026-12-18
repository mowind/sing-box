package tsubasa

import "time"

type wireState uint8

const (
	wireUDP wireState = iota
	wireProbing
	wireFallback
)

type wireAction uint8

const (
	wireActNone wireAction = iota
	wireActStartProbe
	wireActSwitchFallback
	wireActStopProbe
)

const (
	defaultAutoWireLossTrigger   = 0.15
	defaultAutoWireSilentTrigger = 4 * time.Second
	defaultAutoWireProbeWait     = 8 * time.Second
)

type autoWire struct {
	st            wireState
	lossTrigger   float64
	silentTrigger time.Duration
	probeWait     time.Duration
	probeStart    time.Time
}

func newAutoWire(lossTrigger float64, silentTrigger, probeWait time.Duration) *autoWire {
	if lossTrigger <= 0 {
		lossTrigger = defaultAutoWireLossTrigger
	}
	if silentTrigger <= 0 {
		silentTrigger = defaultAutoWireSilentTrigger
	}
	if probeWait <= 0 {
		probeWait = defaultAutoWireProbeWait
	}
	return &autoWire{
		lossTrigger:   lossTrigger,
		silentTrigger: silentTrigger,
		probeWait:     probeWait,
	}
}

func (a *autoWire) scrubbed(loss float64, lossValid bool, sinceRX, sinceTX time.Duration) bool {
	if lossValid && loss >= a.lossTrigger {
		return true
	}
	return sinceRX >= a.silentTrigger && sinceTX < a.silentTrigger
}

func (a *autoWire) recovered(loss float64, lossValid bool, sinceRX time.Duration) bool {
	return sinceRX < a.silentTrigger && (!lossValid || loss < a.lossTrigger)
}

func (a *autoWire) step(now time.Time, loss float64, lossValid bool, sinceRX, sinceTX time.Duration, probeUp bool) wireAction {
	switch a.st {
	case wireUDP:
		if a.scrubbed(loss, lossValid, sinceRX, sinceTX) {
			a.st = wireProbing
			a.probeStart = now
			return wireActStartProbe
		}
	case wireProbing:
		switch {
		case probeUp:
			a.st = wireFallback
			return wireActSwitchFallback
		case a.recovered(loss, lossValid, sinceRX):
			a.st = wireUDP
			return wireActStopProbe
		case now.Sub(a.probeStart) >= a.probeWait:
			a.st = wireUDP
			return wireActStopProbe
		}
	case wireFallback:
	}
	return wireActNone
}
