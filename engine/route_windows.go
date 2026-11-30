//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"math/bits"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// MIB_IPFORWARDROW is 14 DWORDs (56 bytes) as defined by the Windows IP Helper
// API. Address fields (Dest/Mask/NextHop) hold IPv4 addresses in network byte
// order inside the DWORD, so they must be byte-swapped when read on a
// little-endian host; IfIndex/Type/Proto/Age/Metric are plain integers.
type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

// netToHost converts a DWORD read from a MIB address field (network byte order)
// into a host-order IPv4 value, and vice versa when writing one back.
func netToHost(v uint32) uint32 { return bits.ReverseBytes32(v) }

const (
	mibIprTypeIndirect      = 4 // MIB_IPROUTE_TYPE_INDIRECT
	mibIpprotoNetmgmt       = 3 // MIB_IPPROTO_NETMGMT (as set by route.exe)
	errorInsufficientBuffer = 122
)

var (
	iphlpapi                 = syscall.NewLazyDLL("iphlpapi.dll")
	procGetIpForwardTable    = iphlpapi.NewProc("GetIpForwardTable")
	procCreateIpForwardEntry = iphlpapi.NewProc("CreateIpForwardEntry")
	procDeleteIpForwardEntry = iphlpapi.NewProc("DeleteIpForwardEntry")
)

// routeManager owns the high-metric default routes the engine installs on
// egress interfaces. It is a no-op when the process lacks administrator rights;
// every failure is logged rather than fatal.
type routeManager struct {
	mu        sync.Mutex
	statePath string
	owned     map[int]mibIPForwardRow // interface index -> row created by the engine
}

func newRouteManager(configPath string) *routeManager {
	m := &routeManager{
		statePath: routeStatePath(configPath),
		owned:     make(map[int]mibIPForwardRow),
	}
	m.loadState()
	return m
}

// routeStatePath keeps the record of engine-created routes next to the config,
// so an engine restart (or a crashed previous run) can still recognise exactly
// the rows it wrote.
func routeStatePath(configPath string) string {
	if strings.TrimSpace(configPath) == "" {
		return ""
	}
	abs, err := filepath.Abs(configPath)
	if err != nil {
		abs = configPath
	}
	return filepath.Join(filepath.Dir(abs), "engine.routes.json")
}

// routeStateFile is the on-disk record of the default routes the engine added.
//
// Ownership of a forwarding-table row cannot be inferred from the row itself:
// Windows stores no owner, and a VPN client's own default route is byte-for-byte
// identical in shape to a managed one (MIB_IPPROTO_NETMGMT, a round metric such
// as 9000, destination 0.0.0.0/0). Deleting such a row because it "looks like
// ours" removes the adapter's default route and breaks every socket pinned to
// it, which surfaces as "the bound interface has no route to this destination".
// Only the rows listed here are ever removed.
type routeStateFile struct {
	Note string            `json:"note"`
	Rows []routeStateEntry `json:"rows"`
}

type routeStateEntry struct {
	Dest    string `json:"dest"`
	Mask    string `json:"mask"`
	NextHop string `json:"nextHop"`
	IfIndex int    `json:"ifIndex"`
	Metric  int    `json:"metric"`
}

const routeStateNote = "Default routes created by atproxy-engine. Only these rows are ever removed by the engine."

// addrToRowField converts a dotted IPv4 address into the DWORD layout the MIB
// row uses (the address bytes in network order inside the DWORD).
func addrToRowField(text string) (uint32, error) {
	ip := net.ParseIP(strings.TrimSpace(text)).To4()
	if ip == nil {
		return 0, fmt.Errorf("invalid IPv4 address %q", text)
	}
	host := uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
	return netToHost(host), nil
}

func rowFieldToAddr(v uint32) string { return u32ToIP(netToHost(v)).String() }

func (m *routeManager) loadState() {
	if m == nil || m.statePath == "" {
		return
	}
	data, err := os.ReadFile(m.statePath)
	if err != nil {
		// No record yet: this is the first managed run, so nothing is owned.
		return
	}
	var file routeStateFile
	if err := json.Unmarshal(data, &file); err != nil {
		log.Printf("[route] ignoring unreadable route state %s: %v (no route will be removed on that basis)", m.statePath, err)
		return
	}
	for _, entry := range file.Rows {
		dest, destErr := addrToRowField(entry.Dest)
		mask, maskErr := addrToRowField(entry.Mask)
		hop, hopErr := addrToRowField(entry.NextHop)
		if destErr != nil || maskErr != nil || hopErr != nil || entry.IfIndex <= 0 {
			continue
		}
		m.owned[entry.IfIndex] = mibIPForwardRow{
			ForwardDest:    dest,
			ForwardMask:    mask,
			ForwardNextHop: hop,
			ForwardIfIndex: uint32(entry.IfIndex),
			ForwardType:    mibIprTypeIndirect,
			ForwardProto:   mibIpprotoNetmgmt,
			ForwardMetric1: uint32(entry.Metric),
		}
	}
}

func (m *routeManager) saveState() {
	if m == nil || m.statePath == "" {
		return
	}
	file := routeStateFile{Note: routeStateNote, Rows: make([]routeStateEntry, 0, len(m.owned))}
	for _, row := range m.owned {
		file.Rows = append(file.Rows, routeStateEntry{
			Dest:    rowFieldToAddr(row.ForwardDest),
			Mask:    rowFieldToAddr(row.ForwardMask),
			NextHop: rowFieldToAddr(row.ForwardNextHop),
			IfIndex: int(row.ForwardIfIndex),
			Metric:  int(row.ForwardMetric1),
		})
	}
	sort.Slice(file.Rows, func(i, j int) bool { return file.Rows[i].IfIndex < file.Rows[j].IfIndex })
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		log.Printf("[route] could not encode route state: %v", err)
		return
	}
	tmp := m.statePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		log.Printf("[route] could not write route state %s: %v", m.statePath, err)
		return
	}
	if err := os.Rename(tmp, m.statePath); err != nil {
		log.Printf("[route] could not replace route state %s: %v", m.statePath, err)
		_ = os.Remove(tmp)
	}
}

// sameForwardRow reports whether two table rows describe the same route. Only
// the identifying fields are compared; Age and the secondary metrics change as
// the stack ages entries.
func sameForwardRow(a, b mibIPForwardRow) bool {
	return a.ForwardDest == b.ForwardDest &&
		a.ForwardMask == b.ForwardMask &&
		a.ForwardNextHop == b.ForwardNextHop &&
		a.ForwardIfIndex == b.ForwardIfIndex &&
		a.ForwardMetric1 == b.ForwardMetric1
}

// liveForwardRow finds the engine's recorded row in the live table. A recorded
// route that is no longer present was removed by somebody else and is no longer
// the engine's to touch.
func liveForwardRow(rows []mibIPForwardRow, want mibIPForwardRow) (mibIPForwardRow, bool) {
	for _, row := range rows {
		if sameForwardRow(row, want) {
			return row, true
		}
	}
	return mibIPForwardRow{}, false
}

// sync reconciles the managed default routes with the desired set of egress
// interfaces. Routes already present on an interface are left untouched, so the
// engine never fights the operator's own routing configuration or a VPN
// client's default route.
func (m *routeManager) sync(indexes []int) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	rows, err := readForwardRows()
	if err != nil {
		log.Printf("[route] could not read the IPv4 forwarding table: %v", err)
		return
	}
	entries := toRouteEntries(rows)

	want := make(map[int]struct{}, len(indexes))
	for _, idx := range indexes {
		if idx > 0 {
			want[idx] = struct{}{}
		}
	}

	changed := false
	// Forget ownership of rows that vanished: whatever is on the adapter now was
	// put there by another program and must never be deleted by this process.
	for idx, row := range m.owned {
		if _, ok := liveForwardRow(rows, row); !ok {
			delete(m.owned, idx)
			changed = true
		}
	}

	for _, idx := range indexes {
		if idx <= 0 {
			continue
		}
		if _, ours := m.owned[idx]; ours {
			continue
		}
		if hasDefaultRoute(entries, idx) {
			// A default route already carries this interface. It may belong to a
			// VPN client or the operator; adopting it by shape would make this
			// engine delete a route it did not create.
			continue
		}
		nextHop, ok := pickNextHop(entries, idx)
		if !ok {
			log.Printf("[route] no usable next-hop on interface %d; cannot route egress out of it", idx)
			continue
		}
		row, err := createDefaultRoute(idx, nextHop, managedRouteMetric)
		if err != nil {
			log.Printf("[route] could not add default route via %s on interface %d: %v (the engine needs administrator rights to manage routes)", u32ToIP(nextHop), idx, err)
			continue
		}
		m.owned[idx] = *row
		changed = true
		log.Printf("[route] added default route via %s on interface %d (metric %d) so egress no longer depends on the system default route", u32ToIP(nextHop), idx, managedRouteMetric)
	}

	for idx, row := range m.owned {
		if _, keep := want[idx]; keep {
			continue
		}
		if err := deleteForwardRow(row); err != nil {
			log.Printf("[route] could not remove managed default route on interface %d: %v", idx, err)
			continue
		}
		delete(m.owned, idx)
		changed = true
		log.Printf("[route] removed managed default route on interface %d", idx)
	}
	if changed {
		m.saveState()
	}
}

// clear removes every route the engine installed. It is called on shutdown.
func (m *routeManager) clear() {
	if m == nil || len(m.owned) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for idx, row := range m.owned {
		if err := deleteForwardRow(row); err != nil {
			log.Printf("[route] could not remove managed default route on interface %d: %v", idx, err)
			continue
		}
		delete(m.owned, idx)
		log.Printf("[route] removed managed default route on interface %d", idx)
	}
	m.saveState()
}

// purgeLeftovers deletes the default routes this engine recorded on an earlier
// run. It runs when route management is switched off so the "standalone"
// promise is real: the process must not leave a managed 0.0.0.0/0 entry behind
// on any adapter, including entries this process never adopted in memory.
//
// Only rows present in the engine's own state file are touched. A route that
// merely looks like an engine route (MIB_IPPROTO_NETMGMT plus the managed metric
// on a default destination) is never deleted, because a VPN client's own default
// route has exactly that shape and removing it breaks the adapter.
func (m *routeManager) purgeLeftovers() {
	if m == nil || len(m.owned) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	rows, err := readForwardRows()
	if err != nil {
		log.Printf("[route] could not read the IPv4 forwarding table to clean up: %v", err)
		return
	}
	removed := 0
	for idx, row := range m.owned {
		if live, ok := liveForwardRow(rows, row); ok {
			if err := deleteForwardRow(live); err != nil {
				log.Printf("[route] route management is off but the engine's leftover default route on interface %d could not be removed: %v (needs administrator rights)", idx, err)
				continue
			}
			removed++
			log.Printf("[route] removed leftover engine default route on interface %d (route management is off)", idx)
		}
		delete(m.owned, idx)
	}
	m.saveState()
	if removed > 0 {
		log.Printf("[route] engine will not modify the system routing table: removed %d leftover managed route(s)", removed)
	}
}

func toRouteEntries(rows []mibIPForwardRow) []routeEntry {
	entries := make([]routeEntry, 0, len(rows))
	for _, r := range rows {
		entries = append(entries, routeEntry{
			IfIndex:  int(r.ForwardIfIndex),
			Dest:     netToHost(r.ForwardDest),
			Mask:     netToHost(r.ForwardMask),
			NextHop:  netToHost(r.ForwardNextHop),
			Indirect: r.ForwardType == mibIprTypeIndirect,
		})
	}
	return entries
}

func readForwardRows() ([]mibIPForwardRow, error) {
	var size uint32
	ret, _, _ := procGetIpForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if ret != errorInsufficientBuffer && ret != 0 {
		return nil, syscall.Errno(ret)
	}
	if size == 0 {
		return nil, nil
	}
	buf := make([]byte, size)
	ret, _, _ = procGetIpForwardTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if ret != 0 {
		return nil, syscall.Errno(ret)
	}

	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibIPForwardRow{})
	tableOffset := unsafe.Sizeof(uint32(0))
	rows := make([]mibIPForwardRow, 0, numEntries)
	for i := uint32(0); i < numEntries; i++ {
		offset := tableOffset + uintptr(i)*rowSize
		if offset+rowSize > uintptr(len(buf)) {
			break
		}
		rows = append(rows, *(*mibIPForwardRow)(unsafe.Pointer(&buf[offset])))
	}
	return rows, nil
}

func createDefaultRoute(ifIndex int, nextHop uint32, metric int) (*mibIPForwardRow, error) {
	if !usableNextHop(nextHop) {
		return nil, fmt.Errorf("unusable next-hop")
	}
	row := mibIPForwardRow{
		ForwardDest:      0,
		ForwardMask:      0,
		ForwardPolicy:    0,
		ForwardNextHop:   netToHost(nextHop),
		ForwardIfIndex:   uint32(ifIndex),
		ForwardType:      mibIprTypeIndirect,
		ForwardProto:     mibIpprotoNetmgmt,
		ForwardAge:       0,
		ForwardNextHopAS: 0,
		ForwardMetric1:   uint32(metric),
	}
	ret, _, _ := procCreateIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	if ret != 0 {
		return nil, syscall.Errno(ret)
	}
	return &row, nil
}

func deleteForwardRow(row mibIPForwardRow) error {
	ret, _, _ := procDeleteIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	if ret == 0 {
		return nil
	}
	// The stored row may carry a stale age; re-read the live table and delete
	// the matching entry so removal still succeeds.
	rows, err := readForwardRows()
	if err != nil {
		return syscall.Errno(ret)
	}
	for i := range rows {
		live := rows[i]
		if !sameForwardRow(live, row) {
			continue
		}
		ret2, _, _ := procDeleteIpForwardEntry.Call(uintptr(unsafe.Pointer(&live)))
		if ret2 == 0 {
			return nil
		}
		return syscall.Errno(ret2)
	}
	return syscall.Errno(ret)
}
