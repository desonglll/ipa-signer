package device_test

import (
	"testing"

	"github.com/desonglll/ipa-signer/internal/infra/device"
)

func TestParseDevicectlDevicesJSON_ModernAndLegacy(t *testing.T) {
	payload := []byte(`{
  "result": {
    "devices": [
      {
        "identifier": "UUID-IPHONE-1",
        "properties": {
          "connection": {
            "pairingState": "paired",
            "state": "connected",
            "transportType": "wired"
          },
          "hardware": {
            "osPlatform": "iOS",
            "productFamily": "iPhone",
            "productType": "iPhone16,2",
            "udid": "00008130-001240E81AE2001C"
          },
          "software": {
            "osVersionNumber": { "stringValue": "27.3" },
            "osBuildUpdate": { "name": "24C69" }
          },
          "state": {
            "bootState": "booted",
            "name": "Mike's iPhone"
          }
        }
      },
      {
        "identifier": "UUID-WATCH-1",
        "hardwareProperties": {
          "platform": "watchOS",
          "deviceType": "appleWatch",
          "productType": "Watch7,1",
          "udid": "00008310-WATCH"
        },
        "deviceProperties": {
          "name": "Mike's Watch",
          "osVersionNumber": "11.0"
        },
        "connectionProperties": {
          "pairingState": "paired",
          "transportType": "localNetwork"
        }
      }
    ]
  }
}`)

	devs, err := device.ParseDevicectlDevicesJSON(payload)
	if err != nil {
		t.Fatalf("ParseDevicectlDevicesJSON failed: %v", err)
	}
	if len(devs) != 2 {
		t.Fatalf("expected 2 devices, got %d", len(devs))
	}

	iphone := devs[0]
	if !iphone.IsIOS() || iphone.UDID != "00008130-001240E81AE2001C" || iphone.OSVersion != "27.3" || iphone.OSBuild != "24C69" {
		t.Errorf("unexpected parsed iphone: %+v", iphone)
	}
	if iphone.TransportLabel() != "USB" {
		t.Errorf("expected USB transport label, got %q", iphone.TransportLabel())
	}

	watch := devs[1]
	if watch.IsIOS() {
		t.Errorf("watchOS device should not be classified as iOS: %+v", watch)
	}
}
