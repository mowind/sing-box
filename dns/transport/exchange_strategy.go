package transport

import (
	"context"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"

	mDNS "github.com/miekg/dns"
)

type AsyncExchanger = func(ctx context.Context, callback func(response *mDNS.Msg, err error))

func ExchangeSync(ctx context.Context, resolver adapter.DNSTransport, message *mDNS.Msg) (*mDNS.Msg, error) {
	done := make(chan struct{})
	var response *mDNS.Msg
	var err error
	resolver.ExchangeAsync(ctx, message, func(callbackResponse *mDNS.Msg, callbackErr error) {
		response = callbackResponse
		err = callbackErr
		close(done)
	})
	<-done
	return response, err
}

// ExchangeSequential tries exchangers in order until accept returns true
// (nil accept means err == nil); the last result is delivered as-is.
func ExchangeSequential(ctx context.Context, exchangers []AsyncExchanger, accept func(response *mDNS.Msg, err error) bool, callback func(response *mDNS.Msg, err error)) {
	if len(exchangers) == 0 {
		callback(nil, E.New("missing exchangers"))
		return
	}
	if accept == nil {
		accept = func(response *mDNS.Msg, err error) bool {
			return err == nil
		}
	}
	sequential := &sequentialExchange{
		ctx:        ctx,
		exchangers: exchangers,
		accept:     accept,
		callback:   callback,
	}
	sequential.run(0)
}

type sequentialExchange struct {
	ctx        context.Context
	exchangers []AsyncExchanger
	accept     func(response *mDNS.Msg, err error) bool
	callback   func(response *mDNS.Msg, err error)
}

func (s *sequentialExchange) run(index int) {
	for index < len(s.exchangers) {
		ctxErr := s.ctx.Err()
		if ctxErr != nil {
			s.callback(nil, ctxErr)
			return
		}
		currentIndex := index
		state := &sequentialCallState{}
		s.exchangers[currentIndex](s.ctx, func(response *mDNS.Msg, err error) {
			if currentIndex == len(s.exchangers)-1 || s.accept(response, err) {
				s.callback(response, err)
				return
			}
			state.access.Lock()
			if state.returned {
				state.access.Unlock()
				s.run(currentIndex + 1)
				return
			}
			state.continued = true
			state.access.Unlock()
		})
		state.access.Lock()
		state.returned = true
		continued := state.continued
		state.access.Unlock()
		if !continued {
			return
		}
		index = currentIndex + 1
	}
}

type sequentialCallState struct {
	access    sync.Mutex
	returned  bool
	continued bool
}

func ExchangeParallel(ctx context.Context, exchangers []AsyncExchanger, accept func(response *mDNS.Msg, err error) bool, callback func(response *mDNS.Msg, err error)) {
	if len(exchangers) == 0 {
		callback(nil, E.New("missing exchangers"))
		return
	}
	exchangeCtx, cancel := context.WithCancel(ctx)
	parallel := &parallelExchange{
		accept:    accept,
		callback:  callback,
		cancel:    cancel,
		responses: make([]*mDNS.Msg, len(exchangers)),
		errors:    make([]error, len(exchangers)),
		pending:   len(exchangers),
	}
	for i, exchanger := range exchangers {
		exchanger(exchangeCtx, func(response *mDNS.Msg, err error) {
			parallel.complete(i, response, err)
		})
	}
}

type parallelExchange struct {
	access    sync.Mutex
	accept    func(response *mDNS.Msg, err error) bool
	callback  func(response *mDNS.Msg, err error)
	cancel    context.CancelFunc
	responses []*mDNS.Msg
	errors    []error
	pending   int
	completed bool
}

func (p *parallelExchange) complete(index int, response *mDNS.Msg, err error) {
	p.access.Lock()
	if p.completed {
		p.access.Unlock()
		return
	}
	accepted := p.accept(response, err)
	if !accepted {
		p.responses[index] = response
		p.errors[index] = err
		p.pending--
		if p.pending > 0 {
			p.access.Unlock()
			return
		}
	}
	p.completed = true
	p.access.Unlock()
	p.cancel()
	if accepted {
		p.callback(response, err)
		return
	}
	for i, finalResponse := range p.responses {
		if p.errors[i] == nil {
			p.callback(finalResponse, nil)
			return
		}
	}
	p.callback(nil, E.Errors(p.errors...))
}

const DefaultStagger = 400 * time.Millisecond

// ExchangeStaggered fires exchangers[0] immediately and races subsequent exchangers
// every stagger interval until one passes accept or all fail. If all currently
// in-flight exchangers fail before the next stagger deadline, the next exchanger
// is launched immediately.
func ExchangeStaggered(ctx context.Context, exchangers []AsyncExchanger, stagger time.Duration, accept func(response *mDNS.Msg, err error) bool, callback func(response *mDNS.Msg, err error)) {
	if len(exchangers) == 0 {
		callback(nil, E.New("missing exchangers"))
		return
	}
	if len(exchangers) == 1 {
		exchangers[0](ctx, callback)
		return
	}
	if stagger <= 0 {
		stagger = DefaultStagger
	}
	if accept == nil {
		accept = func(response *mDNS.Msg, err error) bool {
			return err == nil
		}
	}
	exchangeCtx, cancel := context.WithCancel(ctx)
	s := &staggeredExchange{
		ctx:        exchangeCtx,
		cancel:     cancel,
		exchangers: exchangers,
		stagger:    stagger,
		accept:     accept,
		callback:   callback,
		responses:  make([]*mDNS.Msg, len(exchangers)),
		errors:     make([]error, len(exchangers)),
	}
	s.stopCtx = context.AfterFunc(ctx, s.onParentCancel)
	s.access.Lock()
	idx, ex, ok := s.takeNextLocked()
	s.access.Unlock()
	if ok {
		ex(exchangeCtx, func(response *mDNS.Msg, err error) {
			s.complete(idx, response, err)
		})
	}
}

type staggeredExchange struct {
	access     sync.Mutex
	ctx        context.Context
	cancel     context.CancelFunc
	stopCtx    func() bool
	exchangers []AsyncExchanger
	stagger    time.Duration
	accept     func(response *mDNS.Msg, err error) bool
	callback   func(response *mDNS.Msg, err error)
	responses  []*mDNS.Msg
	errors     []error
	launched   int
	pending    int
	completed  bool
	stopped    bool
	timer      *time.Timer
	timerGen   uint64
}

func (s *staggeredExchange) onParentCancel() {
	s.access.Lock()
	s.stopped = true
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.access.Unlock()
}

func (s *staggeredExchange) takeNextLocked() (int, AsyncExchanger, bool) {
	if s.completed || s.stopped || s.launched >= len(s.exchangers) {
		return 0, nil, false
	}
	idx := s.launched
	ex := s.exchangers[idx]
	s.launched++
	s.pending++
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	if s.launched < len(s.exchangers) {
		s.timerGen++
		gen := s.timerGen
		s.timer = time.AfterFunc(s.stagger, func() {
			s.onTimer(gen)
		})
	}
	return idx, ex, true
}

func (s *staggeredExchange) onTimer(gen uint64) {
	s.access.Lock()
	if s.completed || s.stopped || s.timerGen != gen {
		s.access.Unlock()
		return
	}
	idx, ex, ok := s.takeNextLocked()
	s.access.Unlock()
	if ok {
		ex(s.ctx, func(response *mDNS.Msg, err error) {
			s.complete(idx, response, err)
		})
	}
}

func (s *staggeredExchange) complete(index int, response *mDNS.Msg, err error) {
	s.access.Lock()
	if s.completed {
		s.access.Unlock()
		return
	}
	if s.accept(response, err) {
		s.completed = true
		if s.timer != nil {
			s.timer.Stop()
			s.timer = nil
		}
		stopCtx := s.stopCtx
		s.access.Unlock()
		if stopCtx != nil {
			stopCtx()
		}
		s.cancel()
		s.callback(response, err)
		return
	}

	s.responses[index] = response
	s.errors[index] = err
	s.pending--
	if s.pending > 0 {
		s.access.Unlock()
		return
	}

	if !s.stopped && s.launched < len(s.exchangers) {
		nextIdx, nextEx, ok := s.takeNextLocked()
		s.access.Unlock()
		if ok {
			nextEx(s.ctx, func(resp *mDNS.Msg, rerr error) {
				s.complete(nextIdx, resp, rerr)
			})
		}
		return
	}

	s.completed = true
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	stopCtx := s.stopCtx
	responses := s.responses
	errs := s.errors[:s.launched]
	s.access.Unlock()
	if stopCtx != nil {
		stopCtx()
	}
	s.cancel()
	for i := range errs {
		if errs[i] == nil {
			s.callback(responses[i], nil)
			return
		}
	}
	s.callback(nil, E.Errors(errs...))
}

func ExchangeWithSearchDomains(ctx context.Context, message *mDNS.Msg, searchDomains []string, selectResolvers func(name string, expanded bool) []adapter.DNSTransport, callback func(response *mDNS.Msg, err error)) {
	if len(message.Question) != 1 {
		callback(nil, os.ErrInvalid)
		return
	}
	original := message.Question[0]
	if len(searchDomains) == 0 || mDNS.CountLabel(original.Name) != 1 {
		exchangeResolvers(ctx, message, selectResolvers(original.Name, false), callback)
		return
	}
	label := strings.TrimSuffix(original.Name, ".")
	exchangers := make([]AsyncExchanger, 0, len(searchDomains)+1)
	for _, domain := range searchDomains {
		exchangers = append(exchangers, func(ctx context.Context, callback func(response *mDNS.Msg, err error)) {
			question := original
			question.Name = label + "." + domain
			request := *message
			request.Question = []mDNS.Question{question}
			exchangeResolvers(ctx, &request, selectResolvers(question.Name, true), func(response *mDNS.Msg, err error) {
				if err == nil {
					restoreOriginalQuestion(response, question.Name, original)
				}
				callback(response, err)
			})
		})
	}
	exchangers = append(exchangers, func(ctx context.Context, callback func(response *mDNS.Msg, err error)) {
		exchangeResolvers(ctx, message, selectResolvers(original.Name, false), callback)
	})
	ExchangeSequential(ctx, exchangers, func(response *mDNS.Msg, err error) bool {
		return err == nil && response.Rcode != mDNS.RcodeNameError
	}, callback)
}

func exchangeResolvers(ctx context.Context, message *mDNS.Msg, resolvers []adapter.DNSTransport, callback func(response *mDNS.Msg, err error)) {
	if len(resolvers) == 0 {
		callback(nil, dns.RcodeNameError)
		return
	}
	ExchangeStaggered(ctx, common.Map(resolvers, func(resolver adapter.DNSTransport) AsyncExchanger {
		return func(ctx context.Context, callback func(response *mDNS.Msg, err error)) {
			resolver.ExchangeAsync(ctx, message, callback)
		}
	}), DefaultStagger, nil, callback)
}

func ExchangeNames(ctx context.Context, names []string, question mDNS.Question, exchangerFor func(fqdn string) AsyncExchanger, callback func(response *mDNS.Msg, err error)) {
	if len(names) == 0 {
		callback(nil, E.New("missing name candidates"))
		return
	}
	search := &nameSearchExchange{question: question}
	nameExchangers := common.Map(names, func(fqdn string) AsyncExchanger {
		return search.wrap(fqdn, exchangerFor(fqdn))
	})
	ExchangeSequential(ctx, nameExchangers, func(response *mDNS.Msg, err error) bool {
		return err == nil && response.Rcode != mDNS.RcodeNameError
	}, func(response *mDNS.Msg, err error) {
		if err != nil || response.Rcode == mDNS.RcodeNameError {
			search.access.Lock()
			nameErrorResponse := search.nameErrorResponse
			search.access.Unlock()
			if nameErrorResponse != nil {
				response, err = nameErrorResponse, nil
			}
		}
		callback(response, err)
	})
}

type nameSearchExchange struct {
	question          mDNS.Question
	access            sync.Mutex
	nameErrorResponse *mDNS.Msg
}

func (s *nameSearchExchange) wrap(fqdn string, exchanger AsyncExchanger) AsyncExchanger {
	return func(ctx context.Context, callback func(response *mDNS.Msg, err error)) {
		exchanger(ctx, func(response *mDNS.Msg, err error) {
			if err == nil {
				restoreOriginalQuestion(response, fqdn, s.question)
				if response.Rcode == mDNS.RcodeNameError {
					s.access.Lock()
					if s.nameErrorResponse == nil || fqdn == s.question.Name {
						s.nameErrorResponse = response
					}
					s.access.Unlock()
				}
			}
			callback(response, err)
		})
	}
}

// Stub resolvers discard Answer RRs whose owner name does not match the question.
func restoreOriginalQuestion(response *mDNS.Msg, fqdn string, question mDNS.Question) {
	response.Question = []mDNS.Question{question}
	for _, record := range response.Answer {
		if strings.EqualFold(record.Header().Name, fqdn) {
			record.Header().Name = question.Name
		}
	}
}

func ValidateQuestionName(name string) error {
	if len(name) > 254 || strings.HasSuffix(strings.ToLower(strings.TrimSuffix(name, ".")), ".onion") {
		return E.New("dns: invalid domain: ", name)
	}
	return nil
}

func NewFanOutRequest(message *mDNS.Msg, fqdn string, authenticatedData bool) *mDNS.Msg {
	question := message.Question[0]
	question.Name = fqdn
	request := &mDNS.Msg{
		MsgHdr: mDNS.MsgHdr{
			Id:                message.Id,
			RecursionDesired:  true,
			AuthenticatedData: authenticatedData,
		},
		Question: []mDNS.Question{question},
		Compress: true,
	}
	request.SetEdns0(buf.UDPBufferSize, false)
	return request
}
