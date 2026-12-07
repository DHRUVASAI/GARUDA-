import dgram from 'node:dgram';
import dns from 'node:dns/promises';
import net from 'node:net';
import os from 'node:os';
import tls from 'node:tls';
import { lookupOuiVendor } from './osProbes';

export interface DeviceFingerprintInput {
  ip?: string | null;
  mac?: string | null;
  hostname?: string | null;
  mdns_name?: string | null;
  mdns_services?: string[];
  mdns_txt?: Record<string, string>;
  ssdp_server?: string | null;
  ssdp_friendly_name?: string | null;
  ssdp_manufacturer?: string | null;
  ssdp_model?: string | null;
  dhcp_vendor_class?: string | null;
  open_ports?: number[];
  ttl?: number | null;
  http_user_agent?: string | null;
  tls_sni?: string | null;
  is_gateway?: boolean;
  is_self?: boolean;
  os_hint?: string | null;
}

export interface DeviceFingerprintResult {
  company: string;
  raw_oui_vendor: string;
  device_name: string;
  model_family: string;
  device_type: 'router' | 'laptop' | 'phone' | 'tablet' | 'tv' | 'printer' | 'iot' | 'gaming' | 'camera' | 'speaker' | 'unknown';
  os_hint: string;
  confidence: number;
  name_source: string;
  is_randomized_mac: boolean;
  evidence_layers: string[];
}

export interface ActiveLanDeviceMetadata {
  ip: string;
  hostname?: string;
  mdns_name?: string;
  mdns_services: string[];
  mdns_txt: Record<string, string>;
  ssdp_server?: string;
  ssdp_friendly_name?: string;
  ssdp_manufacturer?: string;
  ssdp_model?: string;
}

// ==================== 1. IEEE CORPORATE -> CLEAN BRAND NORMALIZER ====================
const COMPANY_ALIASES: Array<[RegExp, string]> = [
  [/\bapple\b/i, 'Apple'],
  [/\bsamsung\b/i, 'Samsung'],
  [/\bgoogle\b|\bnest labs\b/i, 'Google'],
  [/\bamazon\b|\bring\b|\bblink\b/i, 'Amazon'],
  [/\bmotorola\b/i, 'Motorola'],
  [/\bhp inc\b|\bhewlett[\s-]?packard\b|\bcompaq\b|\bomen\b/i, 'HP'],
  [/\bdell\b|\balienware\b/i, 'Dell'],
  [/\blenovo\b|\bthinkpad\b|\blcfc\b/i, 'Lenovo'],
  [/\basus\b|\basustek\b/i, 'ASUS'],
  [/\bacer\b/i, 'Acer'],
  [/\bmsi\b|\bmicro-star\b/i, 'MSI'],
  [/\brazer\b/i, 'Razer'],
  [/\bmicrosoft\b|\bxbox\b/i, 'Microsoft'],
  [/\bsony\b|\bplaystation\b/i, 'Sony'],
  [/\blg electronics\b|\blg innotek\b/i, 'LG'],
  [/\bxiaomi\b|\bredmi\b|\bpoco\b/i, 'Xiaomi'],
  [/\boneplus\b/i, 'OnePlus'],
  [/\boppo\b/i, 'OPPO'],
  [/\bvivo\b/i, 'vivo'],
  [/\brealme\b/i, 'Realme'],
  [/\bnothing technology\b|\bnothing\b/i, 'Nothing'],
  [/\bhuawei\b/i, 'Huawei'],
  [/\bhonor device\b|\bhonor\b/i, 'Honor'],
  [/\bnokia\b|\bhmd global\b/i, 'Nokia'],
  [/\btecno\b|\binfinix\b|\bitel\b/i, 'Transsion'],
  [/\bintel\b/i, 'Intel'],
  [/\bamd\b|\badvanced micro\b/i, 'AMD'],
  [/\bnvidia\b/i, 'NVIDIA'],
  [/\brealtek\b/i, 'Realtek'],
  [/\bbroadcom\b/i, 'Broadcom'],
  [/\bqualcomm\b|\batheros\b/i, 'Qualcomm'],
  [/\bmediatek\b/i, 'MediaTek'],
  [/\bcisco\b|\bmeraki\b/i, 'Cisco'],
  [/\btp-link\b|\btplink\b|\btapo\b/i, 'TP-Link'],
  [/\bnetgear\b|\borbi\b/i, 'Netgear'],
  [/\bubiquiti\b|\bunifi\b/i, 'Ubiquiti'],
  [/\bzyxel\b/i, 'Zyxel'],
  [/\bd-link\b/i, 'D-Link'],
  [/\bmikrotik\b|\brouterboard\b/i, 'MikroTik'],
  [/\blinksys\b|\bbelkin\b/i, 'Linksys'],
  [/\beero\b/i, 'Amazon eero'],
  [/\baruba\b/i, 'HPE Aruba'],
  [/\bjuniper\b/i, 'Juniper'],
  [/\bfortinet\b/i, 'Fortinet'],
  [/\bpalo alto\b/i, 'Palo Alto Networks'],
  [/\bsagemcom\b|\barcadyan\b|\btechnicolor\b|\bvantiva\b|\bfiberhome\b|\bzte\b/i, 'ISP Fiber Gateway'],
  [/\bcanon\b/i, 'Canon'],
  [/\bepson\b|\bseiko epson\b/i, 'Epson'],
  [/\bbrother\b/i, 'Brother'],
  [/\bxerox\b/i, 'Xerox'],
  [/\bkyocera\b/i, 'Kyocera'],
  [/\bnintendo\b/i, 'Nintendo'],
  [/\bvalve\b/i, 'Valve'],
  [/\broku\b/i, 'Roku'],
  [/\bsonos\b/i, 'Sonos'],
  [/\bbose\b/i, 'Bose'],
  [/\bphilips\b|\bsignify\b|\bwiz\b/i, 'Philips Hue'],
  [/\bwyze\b/i, 'Wyze'],
  [/\barlo\b/i, 'Arlo'],
  [/\bhikvision\b/i, 'Hikvision'],
  [/\bdahua\b/i, 'Dahua'],
  [/\btuya\b/i, 'Tuya Smart'],
  [/\bespressif\b/i, 'Espressif'],
  [/\braspberry pi\b/i, 'Raspberry Pi'],
  [/\btcl\b/i, 'TCL'],
  [/\bhisense\b/i, 'Hisense'],
  [/\bvizio\b/i, 'Vizio'],
  [/\btesla\b/i, 'Tesla'],
  [/\bgarmin\b/i, 'Garmin'],
  [/\bfitbit\b/i, 'Fitbit'],
  [/\bchongqing\s+fugui\b/i, 'Foxconn / OEM Wi-Fi'],
  [/\bsjit\b/i, 'SJIT'],
  [/\bazurewave\b/i, 'AzureWave'],
  [/\blite-?on\b/i, 'Lite-On'],
  [/\bmurata\b/i, 'Murata'],
  [/\bfn-?link\b/i, 'Fn-Link'],
  [/\bampak\b/i, 'Ampak'],
  [/\bbilian\b/i, 'Bilian'],
  [/\bcloud network technology\b/i, 'CloudNet'],
  [/\btexas instruments\b/i, 'Texas Instruments'],
  [/\bwingtech\b|\bhuaqin\b|\blongcheer\b/i, 'Android OEM'],
  [/\bvmware\b|\bvirtualbox\b|\bqemu\b|\bproxmox\b|\bdocker\b/i, 'Virtual / Container Host'],
];

export function normalizeCompanyName(rawVendor: string): string {
  const clean = (rawVendor || '').trim();
  if (!clean || clean === 'Unknown Manufacturer' || clean === 'Locally Administered / Virtual NIC') {
    return clean || 'Unknown';
  }
  for (const [pattern, brand] of COMPANY_ALIASES) {
    if (pattern.test(clean)) return brand;
  }
  // Strip noisy legal suffixes for clean display
  return clean
    .replace(/,?\s*(inc\.?|ltd\.?|llc\.?|corp\.?|corporation|co\.?,?\s*ltd\.?|gmbh|s\.?a\.?|plc|pte\.?\s*ltd\.?)\s*$/i, '')
    .trim();
}

// ==================== 2. UNIVERSAL MODEL & PRODUCT SIGNATURE DATABASE ====================
interface DeviceSignature {
  pattern: RegExp;
  company: string;
  device_name: string;
  model_family: string;
  device_type: DeviceFingerprintResult['device_type'];
  os_hint: string;
}

const DEVICE_MODEL_SIGNATURES: DeviceSignature[] = [
  // HP Laptops, Gaming & Printers
  { pattern: /\b(hp[\s_-]?omen|omen[\s_-]?by[\s_-]?hp|omen[\s_-]?(15|16|17|25l|30l|40l|45l|transcend)?|omen)\b/i, company: 'HP', device_name: 'HP OMEN Gaming PC / Laptop', model_family: 'OMEN', device_type: 'laptop', os_hint: 'Windows 11 / HP OMEN' },
  { pattern: /\b(hp[\s_-]?victus|victus)\b/i, company: 'HP', device_name: 'HP Victus Gaming Laptop', model_family: 'Victus', device_type: 'laptop', os_hint: 'Windows 11' },
  { pattern: /\b(hp[\s_-]?spectre|spectre[\s_-]?x360)\b/i, company: 'HP', device_name: 'HP Spectre Laptop', model_family: 'Spectre', device_type: 'laptop', os_hint: 'Windows 11' },
  { pattern: /\b(hp[\s_-]?envy|envy[\s_-]?x360)\b/i, company: 'HP', device_name: 'HP Envy Laptop', model_family: 'Envy', device_type: 'laptop', os_hint: 'Windows 11' },
  { pattern: /\b(hp[\s_-]?pavilion|pavilion)\b/i, company: 'HP', device_name: 'HP Pavilion Laptop', model_family: 'Pavilion', device_type: 'laptop', os_hint: 'Windows 11' },
  { pattern: /\b(elitebook|probook|zbook)\b/i, company: 'HP', device_name: 'HP Enterprise Laptop', model_family: 'EliteBook/ProBook', device_type: 'laptop', os_hint: 'Windows 11 Pro' },
  { pattern: /\b(laserjet|deskjet|officejet|smart[\s_-]?tank|neverstop)\b/i, company: 'HP', device_name: 'HP Network Printer', model_family: 'LaserJet/OfficeJet', device_type: 'printer', os_hint: 'HP Embedded Print OS' },

  // Amazon Alexa / Echo / Fire TV / Kindle / Ring / eero
  { pattern: /\b(echo[\s_-]?dot|echo[\s_-]?pop)\b/i, company: 'Amazon', device_name: 'Amazon Echo Dot (Alexa)', model_family: 'Echo Dot', device_type: 'speaker', os_hint: 'Amazon Alexa / FireOS' },
  { pattern: /\b(echo[\s_-]?show)\b/i, company: 'Amazon', device_name: 'Amazon Echo Show (Alexa)', model_family: 'Echo Show', device_type: 'speaker', os_hint: 'Amazon Alexa / FireOS' },
  { pattern: /\b(echo[\s_-]?studio|echo[\s_-]?plus|echo[\s_-]?flex|amazon[\s_-]?echo|alexa)\b/i, company: 'Amazon', device_name: 'Amazon Alexa / Echo Smart Speaker', model_family: 'Echo / Alexa', device_type: 'speaker', os_hint: 'Amazon Alexa / FireOS' },
  { pattern: /\b(fire[\s_-]?tv|aftm|afts|aftb|aftmm|aftka|firestick)\b/i, company: 'Amazon', device_name: 'Amazon Fire TV Stick / Cube', model_family: 'Fire TV', device_type: 'tv', os_hint: 'FireOS TV' },
  { pattern: /\b(kindle|paperwhite|scribe)\b/i, company: 'Amazon', device_name: 'Amazon Kindle E-Reader', model_family: 'Kindle', device_type: 'tablet', os_hint: 'Kindle Linux' },
  { pattern: /\b(ring[\s_-]?(doorbell|cam|chime|alarm)|ring-)\b/i, company: 'Amazon Ring', device_name: 'Amazon Ring Security Camera / Doorbell', model_family: 'Ring', device_type: 'camera', os_hint: 'Ring Embedded Linux' },
  { pattern: /\b(amazon-[a-f0-9]{6,})\b/i, company: 'Amazon', device_name: 'Amazon Alexa / Echo / Fire Device', model_family: 'Amazon Smart Device', device_type: 'speaker', os_hint: 'Amazon FireOS / Alexa' },
  { pattern: /\beero\b/i, company: 'Amazon eero', device_name: 'Amazon eero Mesh Wi-Fi Router', model_family: 'eero', device_type: 'router', os_hint: 'eeroOS' },

  // Google Nest / Home / Echo / Pixel / Chromecast
  { pattern: /\b(google[\s_-]?nest[\s_-]?hub|nest[\s_-]?hub)\b/i, company: 'Google', device_name: 'Google Nest Hub Smart Display', model_family: 'Nest Hub', device_type: 'speaker', os_hint: 'Google Fuchsia / CastOS' },
  { pattern: /\b(google[\s_-]?home|google[\s_-]?echo|nest[\s_-]?mini|nest[\s_-]?audio|ghome)\b/i, company: 'Google', device_name: 'Google Nest / Home Smart Speaker', model_family: 'Nest / Home', device_type: 'speaker', os_hint: 'Google CastOS' },
  { pattern: /\b(chromecast|google[\s_-]?tv)\b/i, company: 'Google', device_name: 'Google Chromecast / Google TV', model_family: 'Chromecast', device_type: 'tv', os_hint: 'Android TV / CastOS' },
  { pattern: /\b(pixel[\s_-]?(fold|tablet|watch|[0-9]+[a-z]?(\s*pro)?)|google[\s_-]?pixel)\b/i, company: 'Google', device_name: 'Google Pixel Smartphone', model_family: 'Pixel', device_type: 'phone', os_hint: 'Android (Google Pixel)' },
  { pattern: /\b(nest[\s_-]?(cam|doorbell|hello|protect|thermostat))\b/i, company: 'Google', device_name: 'Google Nest Smart Camera / Home Sensor', model_family: 'Nest', device_type: 'camera', os_hint: 'Google Nest Embedded' },

  // Motorola Phones
  { pattern: /\b(moto[\s_-]?razr|motorola[\s_-]?razr|razr[\s_-]?(40|50|60|plus|ultra)?)\b/i, company: 'Motorola', device_name: 'Motorola Razr Foldable Phone', model_family: 'Razr', device_type: 'phone', os_hint: 'Android (Motorola)' },
  { pattern: /\b(moto[\s_-]?edge|motorola[\s_-]?edge|edge[\s_-]?(30|40|50|60|neo|pro|ultra|fusion))\b/i, company: 'Motorola', device_name: 'Motorola Edge Smartphone', model_family: 'Edge', device_type: 'phone', os_hint: 'Android (Motorola)' },
  { pattern: /\b(moto[\s_-]?g[0-9]{1,3}|moto[\s_-]?e[0-9]{1,3}|moto[\s_-]?one|motorola|xt2[0-9]{3})\b/i, company: 'Motorola', device_name: 'Motorola Moto Smartphone', model_family: 'Moto G/E', device_type: 'phone', os_hint: 'Android (Motorola)' },

  // Apple Ecosystem
  { pattern: /\b(iphone|iphone[\s_-]?(1[1-7]|se|pro|max|plus|air))\b/i, company: 'Apple', device_name: 'Apple iPhone', model_family: 'iPhone', device_type: 'phone', os_hint: 'iOS' },
  { pattern: /\b(ipad|ipad[\s_-]?(pro|air|mini))\b/i, company: 'Apple', device_name: 'Apple iPad', model_family: 'iPad', device_type: 'tablet', os_hint: 'iPadOS' },
  { pattern: /\b(macbook[\s_-]?(pro|air)?|macbookpro|macbookair)\b/i, company: 'Apple', device_name: 'Apple MacBook', model_family: 'MacBook', device_type: 'laptop', os_hint: 'macOS' },
  { pattern: /\b(imac|mac[\s_-]?studio|mac[\s_-]?mini|mac[\s_-]?pro)\b/i, company: 'Apple', device_name: 'Apple Mac Desktop', model_family: 'Mac', device_type: 'laptop', os_hint: 'macOS' },
  { pattern: /\b(apple[\s_-]?tv|appletv)\b/i, company: 'Apple', device_name: 'Apple TV', model_family: 'Apple TV', device_type: 'tv', os_hint: 'tvOS' },
  { pattern: /\b(homepod)\b/i, company: 'Apple', device_name: 'Apple HomePod Smart Speaker', model_family: 'HomePod', device_type: 'speaker', os_hint: 'audioOS' },
  { pattern: /\b(apple[\s_-]?watch)\b/i, company: 'Apple', device_name: 'Apple Watch', model_family: 'Watch', device_type: 'iot', os_hint: 'watchOS' },

  // Samsung Ecosystem
  { pattern: /\b(galaxy[\s_-]?tab|sm-x[0-9]{3}|sm-t[0-9]{3})\b/i, company: 'Samsung', device_name: 'Samsung Galaxy Tab', model_family: 'Galaxy Tab', device_type: 'tablet', os_hint: 'Android (One UI)' },
  { pattern: /\b(galaxy[\s_-]?book)\b/i, company: 'Samsung', device_name: 'Samsung Galaxy Book Laptop', model_family: 'Galaxy Book', device_type: 'laptop', os_hint: 'Windows 11' },
  { pattern: /\b(galaxy|sm-s[0-9]{3}|sm-g[0-9]{3}|sm-a[0-9]{3}|sm-f[0-9]{3}|sm-m[0-9]{3}|sm-n[0-9]{3})\b/i, company: 'Samsung', device_name: 'Samsung Galaxy Smartphone', model_family: 'Galaxy', device_type: 'phone', os_hint: 'Android (One UI)' },
  { pattern: /\b(samsung.*tv|qled|neo[\s_-]?qled|tizen|crystal[\s_-]?uhd|the[\s_-]?frame)\b/i, company: 'Samsung', device_name: 'Samsung Smart TV', model_family: 'QLED / Tizen TV', device_type: 'tv', os_hint: 'Samsung Tizen OS' },

  // Xiaomi / Redmi / POCO / OnePlus / OPPO / vivo / Realme / Nothing / Huawei / Honor
  { pattern: /\b(redmi[\s_-]?note|redmi[\s_-]?[0-9a-z]+|redmi)\b/i, company: 'Xiaomi', device_name: 'Xiaomi Redmi Smartphone', model_family: 'Redmi', device_type: 'phone', os_hint: 'Android (HyperOS / MIUI)' },
  { pattern: /\b(poco[\s_-]?[xfmc][0-9]+|poco)\b/i, company: 'Xiaomi', device_name: 'POCO Smartphone', model_family: 'POCO', device_type: 'phone', os_hint: 'Android (HyperOS)' },
  { pattern: /\b(xiaomi[\s_-]?[0-9]+|mi[\s_-]?[0-9]+|mi-phone)\b/i, company: 'Xiaomi', device_name: 'Xiaomi Smartphone', model_family: 'Xiaomi', device_type: 'phone', os_hint: 'Android (HyperOS)' },
  { pattern: /\b(oneplus|op[\s_-]?nord|cph2[0-9]{3}|le2[0-9]{3})\b/i, company: 'OnePlus', device_name: 'OnePlus Smartphone', model_family: 'OnePlus / Nord', device_type: 'phone', os_hint: 'Android (OxygenOS)' },
  { pattern: /\b(oppo[\s_-]?(find|reno|a[0-9]+|f[0-9]+)|oppo)\b/i, company: 'OPPO', device_name: 'OPPO Smartphone', model_family: 'Reno / Find', device_type: 'phone', os_hint: 'Android (ColorOS)' },
  { pattern: /\b(vivo[\s_-]?(x[0-9]+|v[0-9]+|t[0-9]+|y[0-9]+)|iqoo|vivo)\b/i, company: 'vivo', device_name: 'vivo / iQOO Smartphone', model_family: 'vivo / iQOO', device_type: 'phone', os_hint: 'Android (FuntouchOS)' },
  { pattern: /\b(realme[\s_-]?(gt|narzo|[0-9]+)|rmx[0-9]{4}|realme)\b/i, company: 'Realme', device_name: 'Realme Smartphone', model_family: 'Realme', device_type: 'phone', os_hint: 'Android (Realme UI)' },
  { pattern: /\b(nothing[\s_-]?phone|cmf[\s_-]?phone)\b/i, company: 'Nothing', device_name: 'Nothing Phone', model_family: 'Nothing Phone', device_type: 'phone', os_hint: 'Android (Nothing OS)' },
  { pattern: /\b(huawei[\s_-]?(p[0-9]+|mate|nova|pura))\b/i, company: 'Huawei', device_name: 'Huawei Smartphone', model_family: 'Mate / Pura', device_type: 'phone', os_hint: 'HarmonyOS / Android' },
  { pattern: /\b(honor[\s_-]?(magic|[0-9]+|x[0-9]+))\b/i, company: 'Honor', device_name: 'Honor Smartphone', model_family: 'Honor', device_type: 'phone', os_hint: 'Android (MagicOS)' },

  // Major Laptop / Desktop Brands (Dell, Lenovo, ASUS, Acer, MSI, Surface, Razer)
  { pattern: /\b(alienware)\b/i, company: 'Dell', device_name: 'Dell Alienware Gaming PC / Laptop', model_family: 'Alienware', device_type: 'laptop', os_hint: 'Windows 11' },
  { pattern: /\b(dell[\s_-]?(xps|latitude|inspiron|precision|optiplex|g1[56])|xps[\s_-]?1[357])\b/i, company: 'Dell', device_name: 'Dell Laptop / Desktop', model_family: 'XPS / Latitude / Inspiron', device_type: 'laptop', os_hint: 'Windows 11' },
  { pattern: /\b(thinkpad|lenovo[\s_-]?legion|legion[\s_-]?(5|7|9|pro|slim)|ideapad|thinkbook|yoga)\b/i, company: 'Lenovo', device_name: 'Lenovo ThinkPad / Legion / Yoga Laptop', model_family: 'ThinkPad / Legion', device_type: 'laptop', os_hint: 'Windows 11 / Linux' },
  { pattern: /\b(rog[\s_-]?(strix|zephyrus|flow|ally)|asus[\s_-]?(rog|tuf|zenbook|vivobook)|tuf[\s_-]?gaming)\b/i, company: 'ASUS', device_name: 'ASUS ROG / TUF / ZenBook Laptop', model_family: 'ROG / ZenBook', device_type: 'laptop', os_hint: 'Windows 11' },
  { pattern: /\b(acer[\s_-]?(predator|nitro|aspire|swift)|predator[\s_-]?helios)\b/i, company: 'Acer', device_name: 'Acer Predator / Nitro / Aspire Laptop', model_family: 'Predator / Nitro', device_type: 'laptop', os_hint: 'Windows 11' },
  { pattern: /\b(msi[\s_-]?(raider|stealth|katana|cyborg|titan|vector|prestige))\b/i, company: 'MSI', device_name: 'MSI Gaming Laptop / Workstation', model_family: 'MSI Gaming', device_type: 'laptop', os_hint: 'Windows 11' },
  { pattern: /\b(razer[\s_-]?blade)\b/i, company: 'Razer', device_name: 'Razer Blade Gaming Laptop', model_family: 'Blade', device_type: 'laptop', os_hint: 'Windows 11' },
  { pattern: /\b(surface[\s_-]?(pro|laptop|studio|book|go))\b/i, company: 'Microsoft', device_name: 'Microsoft Surface Device', model_family: 'Surface', device_type: 'laptop', os_hint: 'Windows 11' },

  // Gaming Consoles
  { pattern: /\b(playstation[\s_-]?5|ps5)\b/i, company: 'Sony', device_name: 'Sony PlayStation 5', model_family: 'PS5', device_type: 'gaming', os_hint: 'PlayStation OS' },
  { pattern: /\b(playstation[\s_-]?4|ps4)\b/i, company: 'Sony', device_name: 'Sony PlayStation 4', model_family: 'PS4', device_type: 'gaming', os_hint: 'PlayStation OS' },
  { pattern: /\b(xbox[\s_-]?(series|one|360)?)\b/i, company: 'Microsoft', device_name: 'Microsoft Xbox Console', model_family: 'Xbox', device_type: 'gaming', os_hint: 'Xbox OS' },
  { pattern: /\b(nintendo[\s_-]?switch)\b/i, company: 'Nintendo', device_name: 'Nintendo Switch', model_family: 'Switch', device_type: 'gaming', os_hint: 'Horizon OS' },
  { pattern: /\b(steam[\s_-]?deck|steamdeck)\b/i, company: 'Valve', device_name: 'Valve Steam Deck', model_family: 'Steam Deck', device_type: 'gaming', os_hint: 'SteamOS Linux' },

  // Smart TVs, Audio & Printers
  { pattern: /\b(lg[\s_-]?webos|webos[\s_-]?tv|lg[\s_-]?oled|lg[\s_-]?tv)\b/i, company: 'LG', device_name: 'LG webOS Smart TV', model_family: 'LG OLED / webOS', device_type: 'tv', os_hint: 'LG webOS' },
  { pattern: /\b(bravia|sony[\s_-]?tv)\b/i, company: 'Sony', device_name: 'Sony Bravia Smart TV', model_family: 'Bravia', device_type: 'tv', os_hint: 'Google TV / Android TV' },
  { pattern: /\b(roku)\b/i, company: 'Roku', device_name: 'Roku Streaming Device / TV', model_family: 'Roku', device_type: 'tv', os_hint: 'Roku OS' },
  { pattern: /\b(sonos)\b/i, company: 'Sonos', device_name: 'Sonos Smart Speaker / Soundbar', model_family: 'Sonos', device_type: 'speaker', os_hint: 'Sonos OS' },
  { pattern: /\b(bose[\s_-]?(soundbar|home|smart))\b/i, company: 'Bose', device_name: 'Bose Smart Speaker', model_family: 'Bose Smart', device_type: 'speaker', os_hint: 'Bose Embedded' },
  { pattern: /\b(canon[\s_-]?(pixma|imageclass|g[0-9]{4}|mg[0-9]{4}|mf[0-9]{3})|canon.*printer)\b/i, company: 'Canon', device_name: 'Canon Network Printer', model_family: 'PIXMA / imageCLASS', device_type: 'printer', os_hint: 'Canon Print OS' },
  { pattern: /\b(epson[\s_-]?(ecotank|workforce|l[0-9]{4}|xp-)|epson)\b/i, company: 'Epson', device_name: 'Epson Network Printer', model_family: 'EcoTank / WorkForce', device_type: 'printer', os_hint: 'Epson Print OS' },
  { pattern: /\b(brother[\s_-]?(hl-|mfc-|dcp-))\b/i, company: 'Brother', device_name: 'Brother Network Printer', model_family: 'HL / MFC', device_type: 'printer', os_hint: 'Brother Print OS' },

  // Smart Home IoT, Cameras & Routers
  { pattern: /\b(philips[\s_-]?hue|hue[\s_-]?bridge)\b/i, company: 'Philips Hue', device_name: 'Philips Hue Smart Lighting Hub', model_family: 'Hue', device_type: 'iot', os_hint: 'Hue Embedded Linux' },
  { pattern: /\b(tapo|kasa)\b/i, company: 'TP-Link', device_name: 'TP-Link Tapo / Kasa Smart Home Device', model_family: 'Tapo / Kasa', device_type: 'iot', os_hint: 'Embedded RTOS' },
  { pattern: /\b(wyze[\s_-]?cam|wyze)\b/i, company: 'Wyze', device_name: 'Wyze Smart Security Camera', model_family: 'Wyze Cam', device_type: 'camera', os_hint: 'Embedded Linux' },
  { pattern: /\b(hikvision|ds-2cd)\b/i, company: 'Hikvision', device_name: 'Hikvision IP Security Camera / NVR', model_family: 'Hikvision IP Camera', device_type: 'camera', os_hint: 'Embedded Linux CCTV' },
  { pattern: /\b(dahua|ipc-hfw)\b/i, company: 'Dahua', device_name: 'Dahua IP Security Camera / NVR', model_family: 'Dahua IP Camera', device_type: 'camera', os_hint: 'Embedded Linux CCTV' },
  { pattern: /\b(esp32|esp8266|espressif|tasmota|shelly|wled)\b/i, company: 'Espressif', device_name: 'ESP32 / ESP8266 Smart IoT Node', model_family: 'ESP IoT', device_type: 'iot', os_hint: 'FreeRTOS / ESP-IDF' },
  { pattern: /\b(tuya|smartlife)\b/i, company: 'Tuya Smart', device_name: 'Tuya Smart Plug / Bulb / IoT Sensor', model_family: 'Tuya IoT', device_type: 'iot', os_hint: 'Tuya Embedded RTOS' },
  { pattern: /\b(raspberrypi|raspi|rpi[345]?)\b/i, company: 'Raspberry Pi', device_name: 'Raspberry Pi Single-Board Computer', model_family: 'Raspberry Pi', device_type: 'iot', os_hint: 'Raspberry Pi OS (Linux)' },
  { pattern: /\b(tesla|wallconnector)\b/i, company: 'Tesla', device_name: 'Tesla Vehicle / Wall Connector', model_family: 'Tesla', device_type: 'iot', os_hint: 'Tesla Linux' },
  { pattern: /\b(unifi|ubnt|udm-pro|uap-)\b/i, company: 'Ubiquiti', device_name: 'Ubiquiti UniFi Router / Access Point', model_family: 'UniFi', device_type: 'router', os_hint: 'UniFi OS' },
  { pattern: /\b(archer|deco[\s_-]?[a-z0-9]+|omada)\b/i, company: 'TP-Link', device_name: 'TP-Link Archer / Deco Wi-Fi Router', model_family: 'Archer / Deco', device_type: 'router', os_hint: 'TP-Link RouterOS' },
  { pattern: /\b(nighthawk|orbi|netgear)\b/i, company: 'Netgear', device_name: 'Netgear Nighthawk / Orbi Router', model_family: 'Nighthawk / Orbi', device_type: 'router', os_hint: 'Netgear Embedded Linux' },
  { pattern: /\b(zyxel|jiofiber|airtel[\s_-]?xstream|mikrotik|openwrt|asuswrt|fritzbox)\b/i, company: 'Network Gateway', device_name: 'Wi-Fi Router / Fiber Gateway', model_family: 'Router', device_type: 'router', os_hint: 'Embedded Router Linux' },
];

// Fallback default device label per clean company when OUI is known but hostname/mDNS is absent
const COMPANY_DEFAULT_DEVICE: Record<
  string,
  { name: string; type: DeviceFingerprintResult['device_type']; os: string }
> = {
  Apple: { name: 'Apple Device (iPhone / iPad / Mac)', type: 'phone', os: 'iOS / macOS' },
  Samsung: { name: 'Samsung Galaxy / Smart Device', type: 'phone', os: 'Android / Tizen' },
  Google: { name: 'Google Pixel / Nest / Chromecast', type: 'speaker', os: 'Android / CastOS' },
  Amazon: { name: 'Amazon Echo (Alexa) / Fire Device', type: 'speaker', os: 'Amazon FireOS / Alexa' },
  Motorola: { name: 'Motorola Smartphone', type: 'phone', os: 'Android (Motorola)' },
  HP: { name: 'HP PC / Device', type: 'laptop', os: 'Windows / HP' },
  Dell: { name: 'Dell Laptop / Desktop', type: 'laptop', os: 'Windows / Linux' },
  Lenovo: { name: 'Lenovo Laptop / PC', type: 'laptop', os: 'Windows / Linux' },
  ASUS: { name: 'ASUS Laptop / Router', type: 'laptop', os: 'Windows / ASUSWRT' },
  Acer: { name: 'Acer Laptop / PC', type: 'laptop', os: 'Windows' },
  MSI: { name: 'MSI Gaming Laptop / PC', type: 'laptop', os: 'Windows' },
  Microsoft: { name: 'Microsoft Device', type: 'laptop', os: 'Windows' },
  Sony: { name: 'Sony PlayStation / Bravia / Xperia', type: 'gaming', os: 'PlayStation / Android' },
  LG: { name: 'LG Smart TV / Appliance', type: 'tv', os: 'LG webOS' },
  Xiaomi: { name: 'Xiaomi / Redmi / POCO Device', type: 'phone', os: 'Android (HyperOS)' },
  OnePlus: { name: 'OnePlus Smartphone', type: 'phone', os: 'Android (OxygenOS)' },
  OPPO: { name: 'OPPO Smartphone', type: 'phone', os: 'Android (ColorOS)' },
  vivo: { name: 'vivo Smartphone', type: 'phone', os: 'Android (FuntouchOS)' },
  Realme: { name: 'Realme Smartphone', type: 'phone', os: 'Android (Realme UI)' },
  Nothing: { name: 'Nothing Phone', type: 'phone', os: 'Android (Nothing OS)' },
  Huawei: { name: 'Huawei Device', type: 'phone', os: 'HarmonyOS / Android' },
  Honor: { name: 'Honor Smartphone', type: 'phone', os: 'Android (MagicOS)' },
  Nokia: { name: 'Nokia Phone / Fiber ONT', type: 'phone', os: 'Android / Embedded' },
  Intel: { name: 'Intel Wi-Fi Laptop / PC', type: 'laptop', os: 'Windows / Linux' },
  Realtek: { name: 'PC / Smart Device (Realtek Wi-Fi Chip)', type: 'laptop', os: 'Windows / Linux' },
  Broadcom: { name: 'Smart Device / Router (Broadcom Wi-Fi Radio)', type: 'iot', os: 'Embedded Linux' },
  Qualcomm: { name: 'Phone / Router (Qualcomm Wi-Fi Radio)', type: 'phone', os: 'Android / Embedded' },
  MediaTek: { name: 'Smart TV / Phone / Router (MediaTek Wi-Fi Chip)', type: 'iot', os: 'Android / Embedded' },
  SJIT: { name: 'Smart Appliance / IoT (SJIT Wi-Fi/UWB Radio Module)', type: 'iot', os: 'Embedded Wi-Fi / UWB IoT' },
  AzureWave: { name: 'Laptop / Smart TV (AzureWave Wi-Fi Radio)', type: 'iot', os: 'Windows / Embedded Wi-Fi' },
  'Lite-On': { name: 'Laptop / Smart TV (Lite-On Wi-Fi Module)', type: 'laptop', os: 'Windows / Embedded' },
  Murata: { name: 'Phone / Smart Home IoT (Murata Wi-Fi Radio)', type: 'iot', os: 'iOS / Android / Embedded' },
  'Fn-Link': { name: 'Smart TV / Set-Top Box (Fn-Link Wi-Fi Module)', type: 'tv', os: 'Android TV / Embedded' },
  Ampak: { name: 'Smart TV / Tablet (Ampak Wi-Fi Radio)', type: 'iot', os: 'Android / Embedded' },
  Bilian: { name: 'Smart TV / IoT (Bilian Wi-Fi Module)', type: 'iot', os: 'Embedded Wi-Fi' },
  CloudNet: { name: 'Laptop / Smart Device (CloudNet Wi-Fi Module)', type: 'laptop', os: 'Windows / Linux' },
  'Texas Instruments': { name: 'Smart Plug / Bulb / Hub (TI Wi-Fi Radio)', type: 'iot', os: 'Embedded RTOS' },
  'Android OEM': { name: 'Android Smartphone (OEM Hardware)', type: 'phone', os: 'Android' },
  Canon: { name: 'Canon Network Printer', type: 'printer', os: 'Canon Print OS' },
  Epson: { name: 'Epson Network Printer', type: 'printer', os: 'Epson Print OS' },
  Brother: { name: 'Brother Network Printer', type: 'printer', os: 'Brother Print OS' },
  Nintendo: { name: 'Nintendo Switch', type: 'gaming', os: 'Horizon OS' },
  Roku: { name: 'Roku Streaming TV / Stick', type: 'tv', os: 'Roku OS' },
  Sonos: { name: 'Sonos Smart Speaker', type: 'speaker', os: 'Sonos OS' },
  Bose: { name: 'Bose Smart Speaker', type: 'speaker', os: 'Bose Embedded' },
  'Philips Hue': { name: 'Philips Hue Smart Light / Hub', type: 'iot', os: 'Hue Embedded' },
  Wyze: { name: 'Wyze Smart Camera / IoT', type: 'camera', os: 'Embedded Linux' },
  Hikvision: { name: 'Hikvision IP Security Camera', type: 'camera', os: 'Embedded Linux' },
  Dahua: { name: 'Dahua IP Security Camera', type: 'camera', os: 'Embedded Linux' },
  Espressif: { name: 'ESP32 / ESP8266 Smart Home IoT', type: 'iot', os: 'FreeRTOS' },
  'Tuya Smart': { name: 'Tuya Smart Plug / Bulb / IoT', type: 'iot', os: 'Embedded RTOS' },
  'Raspberry Pi': { name: 'Raspberry Pi SBC', type: 'iot', os: 'Linux (Raspberry Pi OS)' },
  'TP-Link': { name: 'TP-Link Router / Smart Device', type: 'router', os: 'Embedded Linux' },
  Netgear: { name: 'Netgear Wi-Fi Router', type: 'router', os: 'Embedded Linux' },
  Ubiquiti: { name: 'Ubiquiti UniFi Network Gear', type: 'router', os: 'UniFi OS' },
  Zyxel: { name: 'Zyxel Fiber Gateway / Router', type: 'router', os: 'Embedded Linux' },
  Cisco: { name: 'Cisco Enterprise Switch / AP', type: 'router', os: 'Cisco IOS' },
  MikroTik: { name: 'MikroTik Router', type: 'router', os: 'RouterOS' },
  'ISP Fiber Gateway': { name: 'ISP Fiber Wi-Fi Gateway', type: 'router', os: 'Embedded Linux' },
};

// ==================== 3. UNIFIED 6-LAYER DEVICE FINGERPRINT RESOLVER ====================
export function fingerprintDevice(input: DeviceFingerprintInput): DeviceFingerprintResult {
  const evidence: string[] = [];
  const mac = (input.mac || '').trim().toUpperCase().replace(/-/g, ':');
  const firstOctet = mac.length >= 2 ? parseInt(mac.slice(0, 2), 16) : NaN;
  const isRandomizedMac = !Number.isNaN(firstOctet) && (firstOctet & 2) !== 0;

  // Layer 1: IEEE OUI Lookup (40,554 hardware manufacturers) + explicit Hypervisor virtual OUIs
  const rawOuiVendor = mac ? lookupOuiVendor(mac) : 'Unknown Manufacturer';
  let company = normalizeCompanyName(rawOuiVendor);
  const virtualOuiLabel =
    mac.startsWith('00:15:5D:') ? 'Hyper-V / WSL Virtual Switch' :
    (mac.startsWith('08:00:27:') || mac.startsWith('0A:00:27:')) ? 'VirtualBox Virtual Adapter' :
    (mac.startsWith('00:50:56:') || mac.startsWith('00:0C:29:') || mac.startsWith('00:05:69:')) ? 'VMware Virtual Adapter' :
    null;
  if (virtualOuiLabel) {
    company = 'Virtual NIC';
    evidence.push(`Hypervisor OUI (${mac.slice(0, 8)} → ${virtualOuiLabel})`);
  } else if (rawOuiVendor !== 'Unknown Manufacturer' && rawOuiVendor !== 'Locally Administered / Virtual NIC') {
    evidence.push(`IEEE OUI (${mac.slice(0, 8)} → ${company})`);
  } else if (isRandomizedMac) {
    evidence.push('LAA Randomized Privacy MAC (iOS/Android/Windows MAC randomization)');
  }

  // Layer 2: Combine all active textual signals (SSDP XML, mDNS TXT/PTR, Hostname, DHCP Vendor)
  const mdnsModel = input.mdns_txt?.md || input.mdns_txt?.model || input.mdns_txt?.ty || '';
  const mdnsFriendly = input.mdns_txt?.fn || '';
  const servicesJoined = (input.mdns_services || []).join(' ');

  if (input.ssdp_friendly_name || input.ssdp_model || input.ssdp_manufacturer) {
    evidence.push(`SSDP/UPnP (${[input.ssdp_manufacturer, input.ssdp_model, input.ssdp_friendly_name].filter(Boolean).join(' · ')})`);
  }
  if (input.mdns_name || mdnsModel || mdnsFriendly || servicesJoined) {
    evidence.push(`mDNS/Bonjour (${[input.mdns_name, mdnsFriendly, mdnsModel, servicesJoined].filter(Boolean).join(' · ')})`);
  }
  if (input.hostname) evidence.push(`Hostname/rDNS (${input.hostname})`);
  if (input.dhcp_vendor_class) evidence.push(`DHCP Option 60 (${input.dhcp_vendor_class})`);
  if (input.http_user_agent) evidence.push(`HTTP User-Agent (${input.http_user_agent.slice(0, 64)})`);
  if (input.tls_sni) evidence.push(`TLS SNI (${input.tls_sni})`);
  if (typeof input.ttl === 'number' && input.ttl > 0) {
    evidence.push(`IPv4 TTL (${input.ttl} → ${input.ttl <= 64 ? 'Linux/macOS/Mobile' : input.ttl <= 128 ? 'Windows' : 'Router'})`);
  }

  const combinedText = [
    input.ssdp_manufacturer,
    input.ssdp_model,
    input.ssdp_friendly_name,
    input.ssdp_server,
    input.mdns_name,
    mdnsFriendly,
    mdnsModel,
    servicesJoined,
    input.hostname,
    input.dhcp_vendor_class,
    input.http_user_agent,
    input.tls_sni,
    input.os_hint,
  ]
    .filter(Boolean)
    .join(' ');

  // Layer 3: Exact Model Signature Match (highest precision)
  let matchedSig: DeviceSignature | null = null;
  for (const sig of DEVICE_MODEL_SIGNATURES) {
    if (sig.pattern.test(combinedText)) {
      matchedSig = sig;
      break;
    }
  }

  // Layer 4: mDNS Service-Type & Open Port Heuristics
  const ports = new Set(input.open_ports || []);
  let inferredType: DeviceFingerprintResult['device_type'] = matchedSig?.device_type || 'unknown';
  let inferredOs = matchedSig?.os_hint || input.os_hint || 'Unknown OS';

  if (ports.size > 0) {
    evidence.push(`Open Ports (${[...ports].slice(0, 8).join(', ')})`);
  }

  if (inferredType === 'unknown') {
    if (input.is_gateway) {
      inferredType = 'router';
    } else if (servicesJoined.includes('_googlecast._tcp')) {
      inferredType = 'speaker';
      if (company === 'Unknown' || company === 'Locally Administered / Virtual NIC') company = 'Google';
      inferredOs = 'Google CastOS';
    } else if (servicesJoined.includes('_ipp._tcp') || servicesJoined.includes('_printer._tcp') || ports.has(9100) || ports.has(631)) {
      inferredType = 'printer';
      inferredOs = 'Network Print Server (IPP)';
    } else if (servicesJoined.includes('_airplay._tcp') || servicesJoined.includes('_raop._tcp')) {
      inferredType = 'tv';
      if (company === 'Unknown' || company === 'Locally Administered / Virtual NIC') company = 'Apple';
    } else if (servicesJoined.includes('_hap._tcp')) {
      inferredType = 'iot';
      inferredOs = 'Apple HomeKit Accessory';
    } else if (ports.has(554) || ports.has(8554)) {
      inferredType = 'camera';
      inferredOs = 'RTSP IP Camera';
    } else if (ports.has(3389) || ports.has(445) || ports.has(135)) {
      inferredType = 'laptop';
      inferredOs = 'Windows PC / Laptop';
    } else if (ports.has(548) || ports.has(5900)) {
      inferredType = 'laptop';
      inferredOs = 'macOS / Desktop';
    } else if (ports.has(62078)) {
      inferredType = 'phone';
      if (company === 'Unknown' || company === 'Locally Administered / Virtual NIC') company = 'Apple';
      inferredOs = 'iOS (lockdownd)';
    } else if (ports.has(5555)) {
      inferredType = 'phone';
      inferredOs = 'Android Device';
    }
  }

  // Resolve final clean company name
  if (matchedSig && (company === 'Unknown' || company === 'Unknown Manufacturer' || company === 'Locally Administered / Virtual NIC' || matchedSig.company !== 'Network Gateway')) {
    if (matchedSig.company !== 'Network Gateway') {
      company = matchedSig.company;
    }
  } else if (input.ssdp_manufacturer) {
    company = normalizeCompanyName(input.ssdp_manufacturer);
  }

  // Layer 5: Construct Exact Human-Readable Device Name + Confidence
  let deviceName = '';
  let modelFamily = matchedSig?.model_family || 'Generic';
  let nameSource = 'oui_fallback';
  let confidence = 45;

  if (input.ssdp_friendly_name && input.ssdp_model) {
    deviceName = `${input.ssdp_friendly_name} (${input.ssdp_model})`;
    modelFamily = input.ssdp_model;
    nameSource = 'ssdp_upnp';
    confidence = 96;
  } else if (mdnsFriendly && mdnsModel) {
    deviceName = `${mdnsFriendly} (${mdnsModel})`;
    modelFamily = mdnsModel;
    nameSource = 'mdns_txt';
    confidence = 95;
  } else if (matchedSig) {
    const cleanHost = (input.hostname || input.mdns_name || '').replace(/\.local$/i, '').trim();
    deviceName =
      cleanHost && !matchedSig.device_name.toLowerCase().includes(cleanHost.toLowerCase())
        ? `${matchedSig.device_name} (${cleanHost})`
        : matchedSig.device_name;
    nameSource = input.ssdp_friendly_name ? 'ssdp_upnp' : input.mdns_name ? 'mdns_dns_sd' : input.hostname ? 'hostname_sig' : 'dhcp_sig';
    confidence = 92;
  } else if (input.ssdp_friendly_name) {
    deviceName = company !== 'Unknown' && !input.ssdp_friendly_name.toLowerCase().includes(company.toLowerCase())
      ? `${company} ${input.ssdp_friendly_name}`
      : input.ssdp_friendly_name;
    nameSource = 'ssdp_upnp';
    confidence = 88;
  } else if (
    (input.hostname || input.mdns_name) &&
    !/^(unknown[_-]?|localhost$|([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$)/i.test(
      (input.mdns_name || input.hostname || '').replace(/\.local$/i, '').trim(),
    )
  ) {
    const cleanHost = (input.mdns_name || input.hostname || '').replace(/\.local$/i, '').trim();
    deviceName =
      company !== 'Unknown' && company !== 'Unknown Manufacturer' && company !== 'Locally Administered / Virtual NIC' && !cleanHost.toLowerCase().includes(company.toLowerCase())
        ? `${company} ${cleanHost}`
        : cleanHost;
    nameSource = input.mdns_name ? 'mdns_dns_sd' : 'rdns_hostname';
    confidence = 84;
  } else if (company === 'Amazon' && input.open_ports?.some((p) => p === 60000 || p === 8009 || p === 5555)) {
    deviceName = 'Amazon Fire TV / Echo Show';
    modelFamily = 'Fire TV';
    inferredType = 'tv';
    inferredOs = 'Amazon FireOS';
    nameSource = 'port_fingerprint';
    confidence = 90;
  } else if (company === 'Amazon' && input.open_ports?.some((p) => p === 4070 || p === 55442 || p === 55443)) {
    deviceName = 'Amazon Alexa / Echo Smart Speaker';
    modelFamily = 'Echo / Alexa';
    inferredType = 'speaker';
    inferredOs = 'Amazon Alexa / FireOS';
    nameSource = 'port_fingerprint';
    confidence = 90;
  } else if (virtualOuiLabel) {
    deviceName = input.ip ? `${virtualOuiLabel} (${input.ip})` : virtualOuiLabel;
    modelFamily = 'Virtual Network Adapter';
    inferredType = 'laptop';
    inferredOs = 'Virtual Switch / Hypervisor';
    nameSource = 'ieee_oui';
    confidence = 90;
  } else if (COMPANY_DEFAULT_DEVICE[company] && !input.open_ports?.some((p) => [62078, 3000, 3001, 8008, 8009, 5555, 7000, 6466, 631, 9100].includes(p))) {
    const fallback = COMPANY_DEFAULT_DEVICE[company];
    deviceName = fallback.name;
    if (inferredType === 'unknown') inferredType = fallback.type;
    if (inferredOs === 'Unknown OS') inferredOs = fallback.os;
    nameSource = 'ieee_oui';
    confidence = 76;
  } else if (input.open_ports?.some((p) => p === 631 || p === 9100)) {
    deviceName = company !== 'Unknown' && company !== 'Unknown Manufacturer' ? `${company} Network Printer` : 'Network Printer (IPP)';
    inferredType = 'printer';
    inferredOs = 'Network Print Server (IPP)';
    nameSource = 'port_fingerprint';
    confidence = 88;
  } else if (input.open_ports?.includes(62078) || input.open_ports?.includes(7000)) {
    deviceName = input.ip ? `Apple iPhone / iPad (${input.ip})` : 'Apple iPhone / iPad';
    company = 'Apple';
    inferredType = 'phone';
    inferredOs = input.open_ports?.includes(62078) ? 'iOS / iPadOS (lockdownd)' : 'Apple iOS / AirPlay';
    nameSource = 'port_fingerprint';
    confidence = 86;
  } else if (input.open_ports?.some((p) => p === 3000 || p === 3001)) {
    deviceName = input.ip ? `LG webOS Smart TV (${input.ip})` : 'LG webOS Smart TV';
    company = 'LG Electronics';
    inferredType = 'tv';
    inferredOs = 'webOS';
    nameSource = 'port_fingerprint';
    confidence = 85;
  } else if (input.open_ports?.some((p) => p === 8008 || p === 8009 || p === 6466)) {
    deviceName = input.ip ? `Android / Google Cast Device (${input.ip})` : 'Android / Google Cast Device';
    company = company !== 'Unknown' ? company : 'Google';
    inferredType = 'tv';
    inferredOs = 'Android / CastOS';
    nameSource = 'port_fingerprint';
    confidence = 82;
  } else if (input.open_ports?.includes(5555)) {
    deviceName = input.ip ? `Android Phone / Tablet (${input.ip})` : 'Android Phone / Tablet';
    inferredType = 'phone';
    inferredOs = 'Android (ADB)';
    nameSource = 'port_fingerprint';
    confidence = 84;
  } else if (company === 'Foxconn / OEM Wi-Fi') {
    deviceName = 'Laptop / Smart TV (Foxconn OEM Wi-Fi)';
    inferredType = 'laptop';
    inferredOs = 'Windows / Android / Smart TV';
    nameSource = 'ieee_oui';
    confidence = 72;
  } else if (company !== 'Unknown' && company !== 'Unknown Manufacturer' && company !== 'Locally Administered / Virtual NIC') {
    deviceName = input.is_gateway ? `${company} Gateway Router` : `${company} Network Device`;
    nameSource = 'ieee_oui';
    confidence = 70;
  } else if (isRandomizedMac) {
    deviceName = input.ip
      ? `Private-MAC Phone / Laptop (Brand Hidden · ${input.ip})`
      : 'Private-MAC Phone / Laptop (Brand Hidden)';
    if (inferredType === 'unknown') inferredType = 'phone';
    if (inferredOs === 'Unknown OS') {
      inferredOs = 'iOS / Android Private Wi-Fi Address (Turn off to show brand)';
    }
    nameSource = 'laa_heuristic';
    confidence = 58;
  } else {
    deviceName = input.ip ? `Network Host (${input.ip})` : 'Unidentified Network Host';
    nameSource = 'ip_fallback';
    confidence = 40;
  }

  if (input.is_gateway) {
    inferredType = 'router';
    if (!/router|gateway|unifi|eero|deco|orbi|nighthawk/i.test(deviceName)) {
      deviceName = `${deviceName} (Gateway)`;
    }
  }

  return {
    company: company || 'Unknown',
    raw_oui_vendor: rawOuiVendor,
    device_name: deviceName,
    model_family: modelFamily,
    device_type: inferredType,
    os_hint: inferredOs,
    confidence,
    name_source: nameSource,
    is_randomized_mac: isRandomizedMac,
    evidence_layers: evidence,
  };
}

// ==================== 4. LIVE ACTIVE LAN PROBES (SSDP, mDNS, rDNS) ====================
function isPrivateRfc1918(ip: string): boolean {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

async function fetchLocalUpnpXml(locationUrl: string): Promise<{
  friendlyName?: string;
  manufacturer?: string;
  modelName?: string;
} | null> {
  try {
    const parsed = new URL(locationUrl);
    if (parsed.protocol !== 'http:') return null;
    // Strict SSRF guard: only query private RFC1918 LAN devices, never cloud metadata or public hosts
    if (!isPrivateRfc1918(parsed.hostname)) return null;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 650);
    const resp = await fetch(parsed.toString(), { signal: ctrl.signal });
    clearTimeout(timer);
    if (!resp.ok) return null;
    const xml = (await resp.text()).slice(0, 32_768);
    const tag = (name: string) => {
      const m = new RegExp(`<${name}[^>]*>([^<]{1,120})</${name}>`, 'i').exec(xml);
      return m ? m[1].trim() : undefined;
    };
    return {
      friendlyName: tag('friendlyName'),
      manufacturer: tag('manufacturer'),
      modelName: tag('modelName') || tag('modelDescription'),
    };
  } catch {
    return null;
  }
}

function isHostLocalIp(ip?: string | null): boolean {
  if (!ip || ip.startsWith('127.')) return false;
  for (const addrs of Object.values(os.networkInterfaces())) {
    if (!addrs) continue;
    for (const a of addrs) {
      if (a.family === 'IPv4' && a.address === ip) return true;
    }
  }
  return false;
}

export async function probeSsdpNeighbors(
  timeoutMs = 700,
  localIp?: string | null,
): Promise<Map<string, ActiveLanDeviceMetadata>> {
  const found = new Map<string, ActiveLanDeviceMetadata>();
  const locations = new Map<string, string>();
  const useLocalIface = isHostLocalIp(localIp);

  await new Promise<void>((resolve) => {
    let sock: dgram.Socket | null = null;
    let closed = false;
    const finish = () => {
      if (closed) return;
      closed = true;
      try {
        sock?.close();
      } catch {
        // ignore
      }
      resolve();
    };
    const timer = setTimeout(finish, timeoutMs);
    timer.unref();

    try {
      sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      sock.on('error', () => {
        clearTimeout(timer);
        finish();
      });
      sock.on('message', (msg, rinfo) => {
        if (!isPrivateRfc1918(rinfo.address)) return;
        const text = msg.toString('utf-8');
        const server = /^SERVER:\s*(.+)$/im.exec(text)?.[1]?.trim();
        const location = /^LOCATION:\s*(.+)$/im.exec(text)?.[1]?.trim();
        const existing = found.get(rinfo.address) || {
          ip: rinfo.address,
          mdns_services: [],
          mdns_txt: {},
        };
        if (server) existing.ssdp_server = server;
        found.set(rinfo.address, existing);
        if (location && !locations.has(rinfo.address)) {
          locations.set(rinfo.address, location);
        }
      });
      const sendDiscovery = () => {
        if (closed || !sock) return;
        if (useLocalIface && localIp) {
          try {
            sock.setMulticastInterface(localIp);
          } catch {
            // ignore
          }
        }
        const probe = Buffer.from(
          'M-SEARCH * HTTP/1.1\r\n' +
            'HOST: 239.255.255.250:1900\r\n' +
            'MAN: "ssdp:discover"\r\n' +
            'MX: 1\r\n' +
            'ST: ssdp:all\r\n\r\n',
        );
        try {
          sock.send(probe, 1900, '239.255.255.250', () => {});
        } catch {
          // ignore
        }
      };
      if (useLocalIface && localIp) {
        sock.bind(0, localIp, sendDiscovery);
      } else {
        sock.bind(0, sendDiscovery);
      }
    } catch {
      clearTimeout(timer);
      finish();
    }
  });

  // Enrich discovered RFC1918 UPnP devices with friendlyName / manufacturer / modelName XML
  await Promise.all(
    [...locations.entries()].slice(0, 12).map(async ([ip, url]) => {
      const xml = await fetchLocalUpnpXml(url);
      if (!xml) return;
      const rec = found.get(ip);
      if (!rec) return;
      if (xml.friendlyName) rec.ssdp_friendly_name = xml.friendlyName;
      if (xml.manufacturer) rec.ssdp_manufacturer = xml.manufacturer;
      if (xml.modelName) rec.ssdp_model = xml.modelName;
    }),
  );

  return found;
}

export async function reverseDnsBatch(
  ips: string[],
  timeoutMs = 450,
  gatewayIp?: string | null,
): Promise<Map<string, string>> {
  const results = new Map<string, string>();
  const targets = ips.filter((ip) => isPrivateRfc1918(ip)).slice(0, 32);
  let gwResolver: dns.Resolver | null = null;
  if (gatewayIp && isPrivateRfc1918(gatewayIp)) {
    try {
      gwResolver = new dns.Resolver();
      gwResolver.setServers([gatewayIp]);
    } catch {
      gwResolver = null;
    }
  }

  await Promise.all(
    targets.map(async (ip) => {
      const lookups: Array<Promise<string[]>> = [dns.reverse(ip)];
      if (gwResolver) lookups.push(gwResolver.reverse(ip));
      for (const p of lookups) p.catch(() => []);
      try {
        const hostnames = await Promise.race([
          Promise.any(lookups.map((p) => p.then((res) => (res && res[0] ? res : Promise.reject(new Error('empty')))))),
          new Promise<string[]>((_, rej) => setTimeout(() => rej(new Error('rdns timeout')), timeoutMs)),
        ]);
        if (hostnames && hostnames[0]) {
          results.set(ip, hostnames[0].replace(/\.$/, ''));
        }
      } catch {
        // ignore missing PTR records
      }
    }),
  );
  return results;
}

function buildDnsQueryPacket(qname: string, qtype = 12): Buffer {
  const header = Buffer.from([0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
  const parts = qname.split('.').filter(Boolean);
  const labels: Buffer[] = [];
  for (const part of parts) {
    const b = Buffer.from(part, 'utf-8');
    labels.push(Buffer.from([b.length]), b);
  }
  labels.push(Buffer.from([0x00]));
  const tail = Buffer.from([(qtype >> 8) & 0xff, qtype & 0xff, 0x00, 0x01]);
  return Buffer.concat([header, ...labels, tail]);
}

function extractReadableDnsStrings(packet: Buffer): { names: string[]; txt: Record<string, string> } {
  const raw = packet.toString('latin1');
  const names = new Set<string>();
  const txt: Record<string, string> = {};

  // Match .local hostnames and service names (allow Apple/Android spaces & apostrophes before .local)
  const nameMatches = raw.match(/[a-zA-Z0-9][a-zA-Z0-9 '’_-]{1,48}(?:\._[a-z0-9-]+)?\.local/gi) || [];
  for (const m of nameMatches) {
    const clean = m.replace(/\s+/g, ' ').trim();
    if (clean.length >= 4 && !/^\d+\.local$/i.test(clean)) names.add(clean);
  }

  // Match TXT key=value pairs (md=Google Nest Mini, fn=Living Room, am=AppleTV, etc.)
  const txtMatches = raw.match(/\b(md|fn|model|am|ty|product|os)=[a-zA-Z0-9 ._/-]{2,48}/g) || [];
  for (const kv of txtMatches) {
    const idx = kv.indexOf('=');
    if (idx > 0) {
      txt[kv.slice(0, idx)] = kv.slice(idx + 1).trim();
    }
  }
  return { names: [...names], txt };
}

/**
 * Active mDNS/Bonjour multicast probe (224.0.0.251:5353) discovering Apple, Google Cast/Nest,
 * AirPlay, HomeKit, and IPP printers on RFC1918 local networks.
 */
export async function probeMdnsNeighbors(
  timeoutMs = 650,
  targetIps: string[] = [],
  localIp?: string | null,
): Promise<Map<string, ActiveLanDeviceMetadata>> {
  const found = new Map<string, ActiveLanDeviceMetadata>();
  const useLocalIface = isHostLocalIp(localIp);
  const validTargets = targetIps.filter((ip) => isPrivateRfc1918(ip)).slice(0, 24);

  await new Promise<void>((resolve) => {
    let sock: dgram.Socket | null = null;
    let closed = false;
    const finish = () => {
      if (closed) return;
      closed = true;
      try {
        sock?.close();
      } catch {
        // ignore
      }
      resolve();
    };
    const timer = setTimeout(finish, timeoutMs);
    timer.unref();

    try {
      sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      sock.on('error', () => {
        clearTimeout(timer);
        finish();
      });
      sock.on('message', (msg, rinfo) => {
        if (!isPrivateRfc1918(rinfo.address)) return;
        const parsed = extractReadableDnsStrings(msg);
        if (!parsed.names.length && !Object.keys(parsed.txt).length) return;
        const existing = found.get(rinfo.address) || {
          ip: rinfo.address,
          mdns_services: [],
          mdns_txt: {},
        };
        for (const n of parsed.names) {
          if (n.startsWith('_') && !existing.mdns_services.includes(n)) {
            existing.mdns_services.push(n);
          } else if (!existing.mdns_name) {
            existing.mdns_name = n;
          }
        }
        Object.assign(existing.mdns_txt, parsed.txt);
        found.set(rinfo.address, existing);
      });
      const sendMdns = () => {
        if (closed || !sock) return;
        if (useLocalIface && localIp) {
          try {
            sock.setMulticastInterface(localIp);
          } catch {
            // ignore
          }
        }
        const queries = [
          '_services._dns-sd._udp.local',
          '_googlecast._tcp.local',
          '_airplay._tcp.local',
          '_raop._tcp.local',
          '_companion-link._tcp.local',
          '_apple-mobdev2._tcp.local',
          '_homekit._tcp.local',
          '_adb-tls-connect._tcp.local',
          '_androidtvremote2._tcp.local',
          '_ipp._tcp.local',
          '_smb._tcp.local',
        ];
        for (const q of queries) {
          try {
            if (!closed) sock.send(buildDnsQueryPacket(q, 12), 5353, '224.0.0.251', () => {});
          } catch {
            // ignore
          }
        }
        // Unicast mDNS reverse-PTR directly to each neighbor IP (works even if AP drops multicast)
        for (const ip of validTargets) {
          const revPtr = `${ip.split('.').reverse().join('.')}.in-addr.arpa`;
          try {
            if (!closed) sock.send(buildDnsQueryPacket(revPtr, 12), 5353, ip, () => {});
          } catch {
            // ignore
          }
        }
      };
      if (useLocalIface && localIp) {
        sock.bind(0, localIp, sendMdns);
      } else {
        sock.bind(0, sendMdns);
      }
    } catch {
      clearTimeout(timer);
      finish();
    }
  });
  return found;
}

/**
 * Active NetBIOS Node Status (UDP 137 NBSTAT) probe resolving Windows PCs, HP OMEN, Dell,
 * Lenovo, and Xbox computer names across RFC1918 LAN targets.
 */
export async function probeNetbiosNames(ips: string[], timeoutMs = 450): Promise<Map<string, string>> {
  const results = new Map<string, string>();
  const targets = ips.filter((ip) => isPrivateRfc1918(ip)).slice(0, 24);
  if (!targets.length) return results;

  // Standard RFC 1002 NBSTAT wildcard query packet ("*")
  const nbstatPacket = Buffer.from([
    0xa1, 0xb2, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x20, 0x43, 0x4b, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00,
    0x00, 0x21, 0x00, 0x01,
  ]);

  await new Promise<void>((resolve) => {
    let sock: dgram.Socket | null = null;
    let closed = false;
    const finish = () => {
      if (closed) return;
      closed = true;
      try {
        sock?.close();
      } catch {
        // ignore
      }
      resolve();
    };
    const timer = setTimeout(finish, timeoutMs);
    timer.unref();

    try {
      sock = dgram.createSocket('udp4');
      sock.on('error', () => {
        clearTimeout(timer);
        finish();
      });
      sock.on('message', (msg, rinfo) => {
        if (!isPrivateRfc1918(rinfo.address) || msg.length < 75) return;
        const nameCount = msg[56] || 0;
        for (let i = 0; i < Math.min(nameCount, 8); i++) {
          const offset = 57 + i * 18;
          if (offset + 18 > msg.length) break;
          const rawName = msg.subarray(offset, offset + 15).toString('ascii').trim();
          const suffix = msg[offset + 15];
          const flags = msg.readUInt16BE(offset + 16);
          const isGroup = (flags & 0x8000) !== 0;
          if (!isGroup && (suffix === 0x00 || suffix === 0x20) && /^[A-Za-z0-9_-]{2,15}$/.test(rawName)) {
            results.set(rinfo.address, rawName);
            break;
          }
        }
      });
      sock.bind(0, () => {
        if (closed || !sock) return;
        for (const ip of targets) {
          try {
            if (!closed) sock.send(nbstatPacket, 137, ip, () => {});
          } catch {
            // ignore
          }
        }
      });
    } catch {
      clearTimeout(timer);
      finish();
    }
  });
  return results;
}

/**
 * Fast non-blocking TCP port probe for identifying Apple iPhones (62078),
 * LG webOS TVs (3000/3001), Google Cast/Android TV (8008/8009), Android ADB (5555),
 * Printers (631/9100), and Routers (80/443).
 */
export async function probeDeviceOpenPorts(
  ips: string[],
  timeoutMs = 350,
): Promise<Map<string, number[]>> {
  const results = new Map<string, number[]>();
  const targets = ips.filter((ip) => isPrivateRfc1918(ip)).slice(0, 32);
  if (!targets.length) return results;

  const portsToCheck = [62078, 7000, 3000, 3001, 8008, 8009, 5555, 6466, 4070, 55443, 60000, 631, 9100, 554, 8000, 80, 443, 8080, 445];
  const tasks: Array<Promise<void>> = [];

  for (const ip of targets) {
    for (const port of portsToCheck) {
      tasks.push(
        new Promise<void>((resolve) => {
          const sock = new net.Socket();
          let done = false;
          const finish = () => {
            if (done) return;
            done = true;
            sock.destroy();
            resolve();
          };
          sock.setTimeout(timeoutMs);
          sock.on('connect', () => {
            const list = results.get(ip) || [];
            list.push(port);
            results.set(ip, list);
            finish();
          });
          sock.on('timeout', finish);
          sock.on('error', finish);
          try {
            sock.connect(port, ip);
          } catch {
            finish();
          }
        }),
      );
    }
  }

  await Promise.all(tasks);
  return results;
}

/**
 * Grabs lightweight HTTP titles / Server headers / Chromecast JSON / TLS certificate CNs from
 * already-detected open LAN ports (Strict RFC1918 only, zero external SSRF).
 */
export async function probeHttpTlsBanners(
  ips: string[],
  portMap: Map<string, number[]>,
  timeoutMs = 450,
): Promise<Map<string, string>> {
  const banners = new Map<string, string>();
  const targets = ips.filter((ip) => isPrivateRfc1918(ip)).slice(0, 24);

  const probeHttp = async (ip: string, port: number, pathStr = '/'): Promise<string | null> => {
    try {
      const ctrl = new AbortController();
      const t = setTimeout(() => ctrl.abort(), timeoutMs);
      const res = await fetch(`http://${ip}:${port}${pathStr}`, { signal: ctrl.signal });
      clearTimeout(t);
      const serverHdr = res.headers.get('server') || '';
      const body = (await res.text()).slice(0, 8192);
      if (port === 8008 && pathStr.includes('eureka_info')) {
        try {
          const j = JSON.parse(body) as { name?: string };
          if (j?.name && j.name.length >= 2) return j.name.trim();
        } catch {
          // ignore
        }
      }
      const titleMatch = /<title[^>]*>([^<]{2,80})<\/title>/i.exec(body);
      const title = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim() : '';
      if (title && !/^(404|403|401|error|index|home|login|welcome)$/i.test(title)) return title;
      if (serverHdr && !/^(nginx|apache|lighttpd|httpd|micro_httpd|goahead)$/i.test(serverHdr.split('/')[0].trim())) {
        return serverHdr.slice(0, 60).trim();
      }
    } catch {
      // ignore
    }
    return null;
  };

  const probeTlsCert = (ip: string, port = 443): Promise<string | null> =>
    new Promise((resolve) => {
      let done = false;
      const sock = tls.connect({ host: ip, port, rejectUnauthorized: false, servername: ip }, () => {
        if (done) return;
        done = true;
        try {
          const cert = sock.getPeerCertificate();
          const cn = typeof cert?.subject?.CN === 'string' ? cert.subject.CN.trim() : '';
          const org = typeof cert?.subject?.O === 'string' ? cert.subject.O.trim() : '';
          sock.destroy();
          if (cn && !/^(localhost|\d+\.\d+\.\d+\.\d+|\*)$/i.test(cn)) {
            resolve(org && !cn.toLowerCase().includes(org.toLowerCase()) ? `${org} ${cn}` : cn);
          } else if (org && !/^(unknown|default|self-signed)$/i.test(org)) {
            resolve(org);
          } else {
            resolve(null);
          }
        } catch {
          sock.destroy();
          resolve(null);
        }
      });
      sock.setTimeout(timeoutMs);
      const bail = () => {
        if (done) return;
        done = true;
        sock.destroy();
        resolve(null);
      };
      sock.on('timeout', bail);
      sock.on('error', bail);
    });

  await Promise.all(
    targets.map(async (ip) => {
      const open = portMap.get(ip) || [];
      if (!open.length) return;
      if (open.includes(8008)) {
        const name = await probeHttp(ip, 8008, '/setup/eureka_info');
        if (name) {
          banners.set(ip, name);
          return;
        }
      }
      for (const p of [631, 80, 8080]) {
        if (!open.includes(p)) continue;
        const b = await probeHttp(ip, p, '/');
        if (b) {
          banners.set(ip, b);
          return;
        }
      }
      if (open.includes(443)) {
        const cn = await probeTlsCert(ip, 443);
        if (cn) banners.set(ip, cn);
      }
    }),
  );

  return banners;
}
