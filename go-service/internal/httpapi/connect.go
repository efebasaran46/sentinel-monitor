package httpapi

import (
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

type connectAddress struct {
	IP  string `json:"ip"`
	URL string `json:"url"`
}

func (s *Server) connectInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.requireAuthentication(w, r) {
		return
	}

	addresses, err := privateLANIPv4Addresses()
	if err != nil {
		s.logger.Printf("list LAN addresses: %v", err)
		writeError(w, http.StatusInternalServerError, "unable to list LAN addresses")
		return
	}
	results := make([]connectAddress, 0, len(addresses))
	for _, address := range addresses {
		results = append(results, connectAddress{
			IP:  address,
			URL: fmt.Sprintf("https://%s:%s", address, s.connectPort),
		})
	}
	writeJSON(w, http.StatusOK, map[string][]connectAddress{"addresses": results})
}

func (s *Server) connectQRCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, http.MethodGet)
		return
	}
	if !s.requireAuthentication(w, r) {
		return
	}
	address := net.ParseIP(strings.TrimSpace(r.URL.Query().Get("ip")))
	if !isPrivateLANIPv4(address) {
		writeError(w, http.StatusBadRequest, "ip must be a private IPv4 address")
		return
	}

	connectURL := fmt.Sprintf("https://%s:%s", address.To4().String(), s.connectPort)
	image, err := qrcode.Encode(connectURL, qrcode.Medium, 280)
	if err != nil {
		s.logger.Printf("create LAN connection QR code: %v", err)
		writeError(w, http.StatusInternalServerError, "unable to create connection QR code")
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if _, err := w.Write(image); err != nil {
		s.logger.Printf("write LAN connection QR code: %v", err)
	}
}

func privateLANIPv4Addresses() ([]string, error) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	unique := make(map[string]struct{})
	for _, address := range addresses {
		var ip net.IP
		switch value := address.(type) {
		case *net.IPNet:
			ip = value.IP
		case *net.IPAddr:
			ip = value.IP
		}
		if !isPrivateLANIPv4(ip) {
			continue
		}
		unique[ip.To4().String()] = struct{}{}
	}
	result := make([]string, 0, len(unique))
	for address := range unique {
		result = append(result, address)
	}
	sort.Strings(result)
	return result, nil
}

func isPrivateLANIPv4(ip net.IP) bool {
	ipv4 := ip.To4()
	return ipv4 != nil && ipv4.IsPrivate() && !ipv4.IsLoopback() && !ipv4.IsLinkLocalUnicast() && !ipv4.IsUnspecified()
}
