package meshtastic

import (
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"go.bug.st/serial"
)

// Transport is a bidirectional byte stream to a Meshtastic node (serial or TCP).
type Transport io.ReadWriteCloser

// openSerial opens a serial port at 115200 8N1 and performs the wake/resync
// dance: write 32 bytes of 0xC3 then pause 100ms.
func openSerial(devicePath string) (Transport, error) {
	mode := &serial.Mode{
		BaudRate: 115200,
		DataBits: 8,
		Parity:   serial.NoParity,
		StopBits: serial.OneStopBit,
	}
	port, err := serial.Open(devicePath, mode)
	if err != nil {
		return nil, fmt.Errorf("open serial %s: %w", devicePath, err)
	}
	// generous read timeout so the state machine can resync on a half frame
	_ = port.SetReadTimeout(serial.NoTimeout)

	wake := make([]byte, 32)
	for i := range wake {
		wake[i] = 0xC3
	}
	if _, err := port.Write(wake); err != nil {
		port.Close()
		return nil, fmt.Errorf("serial wake: %w", err)
	}
	time.Sleep(100 * time.Millisecond)
	return port, nil
}

// openTCP dials a Meshtastic node's TCP API (default port 4403).
func openTCP(host string, port int) (Transport, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial tcp %s: %w", addr, err)
	}
	return conn, nil
}

// detectSerialPort tries to auto-detect a plausible Meshtastic serial device.
func detectSerialPort() (string, error) {
	ports, err := serial.GetPortsList()
	if err != nil {
		return "", err
	}
	// Prefer common USB-serial device names.
	preferred := []string{"ttyUSB", "ttyACM", "cu.usbserial", "cu.usbmodem", "cu.SLAB"}
	for _, pref := range preferred {
		for _, p := range ports {
			if strings.Contains(p, pref) {
				return p, nil
			}
		}
	}
	if len(ports) > 0 {
		return ports[0], nil
	}
	return "", fmt.Errorf("no serial ports found")
}
