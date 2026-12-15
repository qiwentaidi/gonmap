package gonmap

import "time"

const (
	defaultScanTimeout = time.Second
	defaultReadSize    = 10240

	// DefaultVersionIntensity mirrors nmap -sV's default --version-intensity.
	DefaultVersionIntensity = 7
	maxVersionIntensity     = 9
)

type ScanProtocol string

const (
	ScanProtocolAuto ScanProtocol = "auto"
	ScanProtocolTCP  ScanProtocol = "tcp"
	ScanProtocolUDP  ScanProtocol = "udp"
)

type ScanOptions struct {
	Timeout            time.Duration
	ProxyURL           string
	ReadSize           int
	DeepIdentify       bool
	DisableFingerprint bool
	Protocol           ScanProtocol
	// VersionIntensity enables nmap -sV style version detection: in addition to
	// the port-directed probes, probes whose rarity is <= VersionIntensity are
	// tried on every open port. 0 disables this extra probing; values 1-9
	// correspond to nmap's --version-intensity (7 is nmap's -sV default, 9
	// tries all probes, subject to the global Filter).
	VersionIntensity int
}

func (n *Nmap) normalizeScanOptions(options *ScanOptions) ScanOptions {
	normalized := n.defaultScanOptions
	if options != nil {
		if options.Timeout > 0 {
			normalized.Timeout = options.Timeout
		}
		if options.ProxyURL != "" {
			normalized.ProxyURL = options.ProxyURL
		}
		if options.ReadSize > 0 {
			normalized.ReadSize = options.ReadSize
		}
		if options.DeepIdentify {
			normalized.DeepIdentify = true
		}
		if options.VersionIntensity > 0 {
			normalized.VersionIntensity = options.VersionIntensity
		}
		if options.DisableFingerprint {
			normalized.DisableFingerprint = true
		}
		if options.Protocol != "" {
			normalized.Protocol = options.Protocol
		}
	}
	if normalized.Timeout <= 0 {
		normalized.Timeout = defaultScanTimeout
	}
	if normalized.ReadSize <= 0 {
		normalized.ReadSize = defaultReadSize
	}
	if normalized.Protocol == "" {
		normalized.Protocol = ScanProtocolAuto
	}
	if normalized.VersionIntensity < 0 {
		normalized.VersionIntensity = 0
	}
	if normalized.VersionIntensity > maxVersionIntensity {
		normalized.VersionIntensity = maxVersionIntensity
	}
	return normalized
}
