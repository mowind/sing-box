package process

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/winiphlpapi"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var _ Searcher = (*windowsSearcher)(nil)

type windowsSearcher struct {
	tableMu   sync.RWMutex
	table     socketTable
	pathCache *pidPathCache
	gate      refreshGate
}

func NewSearcher(_ Config) (Searcher, error) {
	err := initWin32API()
	if err != nil {
		return nil, E.Cause(err, "init win32 api")
	}
	return &windowsSearcher{
		pathCache: newPIDPathCache(),
	}, nil
}

func initWin32API() error {
	return winiphlpapi.LoadExtendedTable()
}

func (s *windowsSearcher) ResetCache() {
	s.tableMu.Lock()
	s.table = socketTable{}
	s.tableMu.Unlock()
	if s.pathCache != nil {
		s.pathCache.invalidate()
	}
	s.gate.reset()
}

func (s *windowsSearcher) Close() error {
	return nil
}

func (s *windowsSearcher) refreshTables() error {
	tcp4, err := winiphlpapi.GetExtendedTcpTable()
	if err != nil {
		return err
	}
	udp4, err := winiphlpapi.GetExtendedUdpTable()
	if err != nil {
		return err
	}
	tcp6, err := winiphlpapi.GetExtendedTcp6Table()
	if err != nil {
		tcp6 = nil
	}
	udp6, err := winiphlpapi.GetExtendedUdp6Table()
	if err != nil {
		udp6 = nil
	}

	flows := make([]socketFlow, 0, len(tcp4)+len(udp4)+len(tcp6)+len(udp6))
	for i := range tcp4 {
		r := &tcp4[i]
		flows = append(flows, socketFlow{
			proto:      sockProtoTCP,
			localAddr:  winiphlpapi.DwordToAddr(r.DwLocalAddr),
			localPort:  winiphlpapi.DwordToPort(r.DwLocalPort),
			remoteAddr: winiphlpapi.DwordToAddr(r.DwRemoteAddr),
			remotePort: winiphlpapi.DwordToPort(r.DwRemotePort),
			pid:        r.DwOwningPid,
		})
	}
	for i := range tcp6 {
		r := &tcp6[i]
		flows = append(flows, socketFlow{
			proto:      sockProtoTCP,
			localAddr:  netip.AddrFrom16(r.UcLocalAddr).Unmap(),
			localPort:  winiphlpapi.DwordToPort(r.DwLocalPort),
			remoteAddr: netip.AddrFrom16(r.UcRemoteAddr).Unmap(),
			remotePort: winiphlpapi.DwordToPort(r.DwRemotePort),
			pid:        r.DwOwningPid,
		})
	}
	for i := range udp4 {
		r := &udp4[i]
		flows = append(flows, socketFlow{
			proto:     sockProtoUDP,
			localAddr: winiphlpapi.DwordToAddr(r.DwLocalAddr),
			localPort: winiphlpapi.DwordToPort(r.DwLocalPort),
			pid:       r.DwOwningPid,
		})
	}
	for i := range udp6 {
		r := &udp6[i]
		flows = append(flows, socketFlow{
			proto:     sockProtoUDP,
			localAddr: netip.AddrFrom16(r.UcLocalAddr).Unmap(),
			localPort: winiphlpapi.DwordToPort(r.DwLocalPort),
			pid:       r.DwOwningPid,
		})
	}

	next := buildSocketTable(flows)
	s.tableMu.Lock()
	s.table = next
	s.tableMu.Unlock()
	// Invalidate cached PID -> exe paths on every snapshot refresh so recycled
	// PIDs cannot inherit a previous process's executable path.
	if s.pathCache != nil {
		s.pathCache.invalidate()
	}
	return nil
}

func (s *windowsSearcher) lookupPID(proto uint8, source, destination netip.AddrPort) (uint32, bool) {
	s.tableMu.RLock()
	pid, ok := s.table.lookup(proto, source, destination)
	s.tableMu.RUnlock()
	if ok {
		return pid, true
	}
	if !s.gate.refresh(s.refreshTables) {
		return 0, false
	}
	s.tableMu.RLock()
	pid, ok = s.table.lookup(proto, source, destination)
	s.tableMu.RUnlock()
	return pid, ok
}

func (s *windowsSearcher) FindProcessInfo(ctx context.Context, network string, source netip.AddrPort, destination netip.AddrPort, level FindLevel) (*adapter.ConnectionOwner, error) {
	var proto uint8
	switch network {
	case N.NetworkTCP:
		proto = sockProtoTCP
	case N.NetworkUDP:
		proto = sockProtoUDP
	default:
		return s.findSocketOwnerDirect(network, source, destination, level)
	}

	pid, ok := s.lookupPID(proto, source, destination)
	if !ok {
		return nil, ErrNotFound
	}
	if level < FindLevelPath {
		return &adapter.ConnectionOwner{ProcessID: pid, UserId: -1}, nil
	}

	var path string
	var err error
	if s.pathCache != nil {
		var cached bool
		var epoch uint64
		path, epoch, cached = s.pathCache.lookup(pid)
		if !cached {
			path, err = getProcessPath(pid)
			if err != nil {
				return &adapter.ConnectionOwner{ProcessID: pid, UserId: -1}, err
			}
			s.pathCache.store(pid, path, epoch)
		}
	} else {
		path, err = getProcessPath(pid)
		if err != nil {
			return &adapter.ConnectionOwner{ProcessID: pid, UserId: -1}, err
		}
	}

	processPaths := []string{path}
	if strings.EqualFold(filepath.Base(path), "svchost.exe") {
		if owner, oerr := winiphlpapi.FindSocketOwner(network, source, destination); oerr == nil && owner.ServiceName != "" {
			if servicePath, serviceErr := getServiceDLLPath(owner.ServiceName); serviceErr == nil {
				processPaths = []string{servicePath, path}
			}
		}
	}
	return &adapter.ConnectionOwner{ProcessID: pid, ProcessPaths: processPaths, UserId: -1}, nil
}

func (s *windowsSearcher) findSocketOwnerDirect(network string, source netip.AddrPort, destination netip.AddrPort, level FindLevel) (*adapter.ConnectionOwner, error) {
	owner, err := winiphlpapi.FindSocketOwner(network, source, destination)
	if err != nil {
		return nil, err
	}
	if level < FindLevelPath {
		return &adapter.ConnectionOwner{ProcessID: owner.Pid, UserId: -1}, nil
	}
	path, err := getProcessPath(owner.Pid)
	if err != nil {
		return &adapter.ConnectionOwner{ProcessID: owner.Pid, UserId: -1}, err
	}
	processPaths := []string{path}
	if owner.ServiceName != "" {
		servicePath, serviceErr := getServiceDLLPath(owner.ServiceName)
		if serviceErr == nil {
			processPaths = []string{servicePath, path}
		}
	}
	return &adapter.ConnectionOwner{ProcessID: owner.Pid, ProcessPaths: processPaths, UserId: -1}, nil
}

func getServiceDLLPath(serviceName string) (string, error) {
	serviceKeyPath := `SYSTEM\CurrentControlSet\Services\` + serviceName
	var lastErr error
	for _, keyPath := range []string{serviceKeyPath + `\Parameters`, serviceKeyPath} {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE)
		if err != nil {
			lastErr = err
			continue
		}
		value, valueType, err := key.GetStringValue("ServiceDll")
		key.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if valueType == registry.EXPAND_SZ {
			return registry.ExpandString(value)
		}
		return value, nil
	}
	return "", lastErr
}

func getProcessPath(pid uint32) (string, error) {
	switch pid {
	case 0:
		return ":System Idle Process", nil
	case 4:
		return ":System", nil
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(handle)
	size := uint32(syscall.MAX_LONG_PATH)
	buf := make([]uint16, syscall.MAX_LONG_PATH)
	err = windows.QueryFullProcessImageName(handle, 0, &buf[0], &size)
	if err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}
