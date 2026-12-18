package subserver

import "html/template"

type AppLink struct {
	Name string
	URL  template.URL
	Note string
}

type OSApps struct {
	Key   string
	Label string
	Apps  []AppLink
}

func DownloadHub() []OSApps {
	return []OSApps{
		{Key: "android", Label: "Android", Apps: []AppLink{
			{Name: "v2rayNG", URL: "https://github.com/2dust/v2rayNG/releases/latest", Note: "Xray"},
			{Name: "Hiddify", URL: "https://github.com/hiddify/hiddify-app/releases/latest", Note: "Universal"},
			{Name: "Happ", URL: "https://play.google.com/store/apps/details?id=com.happproxy", Note: "Xray"},
			{Name: "WireGuard", URL: "https://play.google.com/store/apps/details?id=com.wireguard.android", Note: "WireGuard"},
			{Name: "AmneziaWG", URL: "https://play.google.com/store/apps/details?id=org.amnezia.awg", Note: "AmneziaWG"},
			{Name: "OpenVPN Connect", URL: "https://play.google.com/store/apps/details?id=net.openvpn.openvpn", Note: "OpenVPN"},
		}},
		{Key: "ios", Label: "iOS", Apps: []AppLink{
			{Name: "Streisand", URL: "https://apps.apple.com/app/streisand/id6450534064", Note: "Xray"},
			{Name: "Hiddify", URL: "https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532", Note: "Universal"},
			{Name: "Happ", URL: "https://apps.apple.com/app/happ-proxy-utility/id6504287215", Note: "Xray"},
			{Name: "V2Box", URL: "https://apps.apple.com/app/v2box-v2ray-client/id6446814690", Note: "Xray"},
			{Name: "WireGuard", URL: "https://apps.apple.com/app/wireguard/id1441195209", Note: "WireGuard"},
			{Name: "AmneziaWG", URL: "https://apps.apple.com/app/amneziawg/id6478942365", Note: "AmneziaWG"},
			{Name: "OpenVPN Connect", URL: "https://apps.apple.com/app/openvpn-connect/id590379981", Note: "OpenVPN"},
		}},
		{Key: "windows", Label: "Windows", Apps: []AppLink{
			{Name: "v2rayN", URL: "https://github.com/2dust/v2rayN/releases/latest", Note: "Xray"},
			{Name: "Hiddify", URL: "https://github.com/hiddify/hiddify-app/releases/latest", Note: "Universal"},
			{Name: "Happ", URL: "https://github.com/Happ-proxy/happ-desktop/releases/latest", Note: "Xray"},
			{Name: "Clash Verge", URL: "https://github.com/clash-verge-rev/clash-verge-rev/releases/latest", Note: "Clash"},
			{Name: "WireGuard", URL: "https://www.wireguard.com/install/", Note: "WireGuard"},
			{Name: "AmneziaWG", URL: "https://github.com/amnezia-vpn/amneziawg-windows-client/releases/latest", Note: "AmneziaWG"},
			{Name: "OpenVPN Connect", URL: "https://openvpn.net/client/", Note: "OpenVPN"},
		}},
		{Key: "macos", Label: "macOS", Apps: []AppLink{
			{Name: "Streisand", URL: "https://apps.apple.com/app/streisand/id6450534064", Note: "Xray"},
			{Name: "Hiddify", URL: "https://github.com/hiddify/hiddify-app/releases/latest", Note: "Universal"},
			{Name: "Happ", URL: "https://apps.apple.com/app/happ-proxy-utility/id6504287215", Note: "Xray"},
			{Name: "Clash Verge", URL: "https://github.com/clash-verge-rev/clash-verge-rev/releases/latest", Note: "Clash"},
			{Name: "WireGuard", URL: "https://apps.apple.com/app/wireguard/id1451685025", Note: "WireGuard"},
			{Name: "AmneziaWG", URL: "https://apps.apple.com/app/amneziawg/id6478942365", Note: "AmneziaWG"},
			{Name: "OpenVPN Connect", URL: "https://openvpn.net/client/", Note: "OpenVPN"},
		}},
		{Key: "linux", Label: "Linux", Apps: []AppLink{
			{Name: "Hiddify", URL: "https://github.com/hiddify/hiddify-app/releases/latest", Note: "Universal"},
			{Name: "v2rayN", URL: "https://github.com/2dust/v2rayN/releases/latest", Note: "Xray"},
			{Name: "Clash Verge", URL: "https://github.com/clash-verge-rev/clash-verge-rev/releases/latest", Note: "Clash"},
			{Name: "WireGuard", URL: "https://www.wireguard.com/install/", Note: "WireGuard"},
			{Name: "AmneziaWG", URL: "https://github.com/amnezia-vpn/amneziawg-tools/releases/latest", Note: "AmneziaWG"},
			{Name: "OpenVPN", URL: "https://openvpn.net/community-downloads/", Note: "OpenVPN"},
		}},
	}
}
