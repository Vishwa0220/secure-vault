package keystore

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/ioutil"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// EnvironmentFingerprint creates a unique identifier for this deployment
// Combines multiple machine-specific attributes
type EnvironmentFingerprint struct {
	MachineID      string
	NetworkMACs    []string
	DiskSerials    []string
	CPUInfo        string
	DeploymentUUID string
	BootID         string
}

// NewEnvironmentFingerprint collects machine-specific data
func NewEnvironmentFingerprint() (*EnvironmentFingerprint, error) {
	fp := &EnvironmentFingerprint{}

	// 1. Machine ID (persistent across reboots)
	fp.MachineID = getMachineID()

	// 2. Network MAC addresses (persistent)
	fp.NetworkMACs = getNetworkMACs()

	// 3. Disk serial numbers (persistent)
	fp.DiskSerials = getDiskSerials()

	// 4. CPU information (persistent)
	fp.CPUInfo = getCPUInfo()

	// 5. Deployment UUID (generated once, stored)
	var err error
	fp.DeploymentUUID, err = getOrCreateDeploymentUUID()
	if err != nil {
		return nil, err
	}

	// 6. Boot ID (changes on reboot - for additional security)
	fp.BootID = getBootID()

	return fp, nil
}

// DeriveKey derives a 32-byte key from environment fingerprint
func (fp *EnvironmentFingerprint) DeriveKey() ([]byte, error) {
	// Combine all fingerprint components
	combined := fmt.Sprintf(
		"machineID:%s|macs:%s|disks:%s|cpu:%s|deployment:%s|boot:%s",
		fp.MachineID,
		strings.Join(fp.NetworkMACs, ","),
		strings.Join(fp.DiskSerials, ","),
		fp.CPUInfo,
		fp.DeploymentUUID,
		fp.BootID,
	)

	// Use BLAKE2b-256 to derive key
	hash := blake2b.Sum256([]byte(combined))

	return hash[:], nil
}

// getMachineID returns system machine ID
func getMachineID() string {
	// Try /etc/machine-id (systemd)
	if data, err := ioutil.ReadFile("/etc/machine-id"); err == nil {
		return strings.TrimSpace(string(data))
	}

	// Try /var/lib/dbus/machine-id
	if data, err := ioutil.ReadFile("/var/lib/dbus/machine-id"); err == nil {
		return strings.TrimSpace(string(data))
	}

	// Try DMI product UUID
	if data, err := ioutil.ReadFile("/sys/class/dmi/id/product_uuid"); err == nil {
		return strings.TrimSpace(string(data))
	}

	// Try container ID (Docker)
	if data, err := ioutil.ReadFile("/proc/self/cgroup"); err == nil {
		// Extract container ID from cgroup
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			if strings.Contains(line, "docker") {
				parts := strings.Split(line, "/")
				if len(parts) > 0 {
					containerID := parts[len(parts)-1]
					if len(containerID) >= 12 {
						return containerID[:12] // Docker container ID
					}
				}
			}
		}
	}

	// Fallback: hostname + random UUID (least secure)
	hostname, _ := os.Hostname()
	return fmt.Sprintf("%s-%s", hostname, generateUUID())
}

// getNetworkMACs returns all network MAC addresses
func getNetworkMACs() []string {
	var macs []string

	interfaces, err := net.Interfaces()
	if err != nil {
		return macs
	}

	for _, iface := range interfaces {
		// Skip loopback and virtual interfaces
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.HasPrefix(iface.Name, "veth") || strings.HasPrefix(iface.Name, "docker") {
			continue
		}

		mac := iface.HardwareAddr.String()
		if mac != "" && mac != "00:00:00:00:00:00" {
			// Hash MAC for privacy
			hash := sha256.Sum256([]byte(mac))
			macs = append(macs, hex.EncodeToString(hash[:8]))
		}
	}

	return macs
}

// getDiskSerials returns disk serial numbers (hashed for privacy)
func getDiskSerials() []string {
	var serials []string

	// Try to read from /sys/block/*/device/serial
	entries, err := ioutil.ReadDir("/sys/block")
	if err != nil {
		return serials
	}

	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "sd") || strings.HasPrefix(entry.Name(), "nvme") || strings.HasPrefix(entry.Name(), "vd") {
			serialPath := fmt.Sprintf("/sys/block/%s/device/serial", entry.Name())
			if data, err := ioutil.ReadFile(serialPath); err == nil {
				serial := strings.TrimSpace(string(data))
				// Hash serial for privacy
				hash := sha256.Sum256([]byte(serial))
				serials = append(serials, hex.EncodeToString(hash[:8]))
			}
		}
	}

	return serials
}

// getCPUInfo returns CPU information
func getCPUInfo() string {
	return fmt.Sprintf("%s-%d-%s", runtime.GOARCH, runtime.NumCPU(), runtime.Version())
}

// getOrCreateDeploymentUUID returns or creates a deployment-specific UUID
func getOrCreateDeploymentUUID() (string, error) {
	uuidPath := "/var/lib/secure-vault/deployment.uuid"

	// Try to read existing UUID
	if data, err := ioutil.ReadFile(uuidPath); err == nil {
		return strings.TrimSpace(string(data)), nil
	}

	// Generate new UUID
	uuid := generateUUID()

	// Store it
	os.MkdirAll(filepath.Dir(uuidPath), 0700)
	if err := ioutil.WriteFile(uuidPath, []byte(uuid), 0600); err != nil {
		return "", err
	}

	return uuid, nil
}

// getBootID returns boot session ID (changes on reboot)
func getBootID() string {
	// Read /proc/sys/kernel/random/boot_id
	if data, err := ioutil.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		return strings.TrimSpace(string(data))
	}

	// Fallback: use deployment UUID (won't change on reboot, but acceptable)
	uuid, _ := getOrCreateDeploymentUUID()
	return uuid
}

// generateUUID generates a random UUID
func generateUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
