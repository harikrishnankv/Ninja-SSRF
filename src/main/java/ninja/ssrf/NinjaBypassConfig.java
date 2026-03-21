package ninja.ssrf;

/**
 * Shared Ninja Bypasses configuration used by all attack/config windows.
 * Any configuration UI that sends requests should:
 * <ul>
 *   <li>Include a "Ninja Bypasses" dropdown using {@link #getBypassOptions()} and bind
 *       selection to {@link #getCurrentBypass()} / {@link #setCurrentBypass(String)}.</li>
 *   <li>When building request URLs, pass the host through {@link #applyToHost(String)}.</li>
 * </ul>
 */
public final class NinjaBypassConfig {

    // Display labels for the dropdown
    public static final String BYPASS_NONE = "None";
    public static final String BYPASS_ALL = "All bypasses (rotate)";
    public static final String BYPASS_IP_TO_DECIMAL = "IP to decimal";
    public static final String BYPASS_IP_HEX_DWORD = "IP to hex dword (0x...)";
    public static final String BYPASS_IP_DOTTED_HEX = "IP to dotted hex";
    public static final String BYPASS_IP_OCTAL = "IP to octal";
    public static final String BYPASS_IP_LEADING_ZERO = "IP with leading zeros";
    public static final String BYPASS_NIP_IO = "nip.io domain (x.x.x.x.nip.io)";

    // Order in the UI: first none, then all, then individual techniques
    private static final String[] OPTIONS = new String[] {
            BYPASS_NONE,
            BYPASS_ALL,
            BYPASS_IP_TO_DECIMAL,
            BYPASS_IP_HEX_DWORD,
            BYPASS_IP_DOTTED_HEX,
            BYPASS_IP_OCTAL,
            BYPASS_IP_LEADING_ZERO,
            BYPASS_NIP_IO
    };

    private static volatile String currentBypass = BYPASS_NONE;

    private NinjaBypassConfig() {}

    public static String getCurrentBypass() {
        return currentBypass;
    }

    public static void setCurrentBypass(String bypass) {
        if (bypass != null) {
            currentBypass = bypass;
        }
    }

    /** Options for the Ninja Bypasses dropdown; use in any configuration window. */
    public static String[] getBypassOptions() {
        return OPTIONS.clone();
    }

    /**
     * Apply the currently selected bypass to a host string (e.g. for SSRF payloads).
     * Used for display / simple modes. For "All bypasses", this returns one representative
     * encoding (decimal); the per-request rotation is handled by {@link #applyToHostForPort}.
     */
    public static String applyToHost(String host) {
        if (host == null || host.isEmpty()) return host;
        switch (currentBypass) {
            case BYPASS_IP_TO_DECIMAL: {
                String v = ipv4ToDecimal(host);
                return v != null ? v : host;
            }
            case BYPASS_IP_HEX_DWORD: {
                String v = ipv4ToHexDword(host);
                return v != null ? v : host;
            }
            case BYPASS_IP_DOTTED_HEX: {
                String v = ipv4ToDottedHex(host);
                return v != null ? v : host;
            }
            case BYPASS_IP_OCTAL: {
                String v = ipv4ToOctal(host);
                return v != null ? v : host;
            }
            case BYPASS_IP_LEADING_ZERO: {
                String v = ipv4ToLeadingZero(host);
                return v != null ? v : host;
            }
            case BYPASS_NIP_IO: {
                String v = ipv4ToNipIo(host);
                return v != null ? v : host;
            }
            case BYPASS_ALL:
                // Representative encoding for labels; actual rotation happens per port.
                String v = ipv4ToDecimal(host);
                return v != null ? v : host;
            case BYPASS_NONE:
            default:
                return host;
        }
    }

    /**
     * Apply the currently selected bypass to a host, with optional per-port rotation.
     * For "All bypasses", this cycles through multiple encodings across ports in the range.
     */
    public static String applyToHostForPort(String host, int startPort, int port) {
        if (host == null || host.isEmpty()) return host;
        if (!BYPASS_ALL.equals(currentBypass)) {
            return applyToHost(host);
        }
        int[] octets = parseIPv4(host);
        if (octets == null) {
            return host;
        }
        // Rotate between the individual encodings for each port
        String[] variants = new String[] {
                encodeDecimal(octets),
                encodeHexDword(octets),
                encodeDottedHex(octets),
                encodeOctal(octets),
                encodeLeadingZero(octets),
                "[::ffff:" + octets[0] + "." + octets[1] + "." + octets[2] + "." + octets[3] + "]",
                octets[0] + "." + octets[1] + "." + octets[2] + "." + octets[3] + ".nip.io"
        };
        int count = variants.length;
        int idx = Math.floorMod(port - startPort, count);
        String chosen = variants[idx];
        return chosen != null ? chosen : host;
    }

    /** Convert IPv4 to decimal notation (e.g. 127.0.0.1 -> 2130706433). Returns null if not valid IPv4. */
    public static String ipv4ToDecimal(String host) {
        int[] octets = parseIPv4(host);
        if (octets == null) return null;
        return encodeDecimal(octets);
    }

    /** Convert IPv4 to a single 0x-prefixed hex dword, e.g. 127.0.0.1 -> 0x7f000001. */
    public static String ipv4ToHexDword(String host) {
        int[] octets = parseIPv4(host);
        if (octets == null) return null;
        return encodeHexDword(octets);
    }

    /** Convert IPv4 to dotted hex, e.g. 127.0.0.1 -> 0x7f.0x00.0x00.0x01. */
    public static String ipv4ToDottedHex(String host) {
        int[] octets = parseIPv4(host);
        if (octets == null) return null;
        return encodeDottedHex(octets);
    }

    /** Convert IPv4 to dotted octal, e.g. 127.0.0.1 -> 0177.0.0.1. */
    public static String ipv4ToOctal(String host) {
        int[] octets = parseIPv4(host);
        if (octets == null) return null;
        return encodeOctal(octets);
    }

    /** Convert IPv4 to dotted decimal with leading zeros, e.g. 127.0.0.1 -> 127.000.000.001. */
    public static String ipv4ToLeadingZero(String host) {
        int[] octets = parseIPv4(host);
        if (octets == null) return null;
        return encodeLeadingZero(octets);
    }

    /**
     * Convert IPv4 to a nip.io-style domain, e.g. 127.0.0.1 -> 127.0.0.1.nip.io.
     * nip.io maps <anything>.<IP>.nip.io back to that IP, as documented in the SSRF
     * cheatsheet from PayloadsAllTheThings.
     */
    public static String ipv4ToNipIo(String host) {
        int[] octets = parseIPv4(host);
        if (octets == null) return null;
        return octets[0] + "." + octets[1] + "." + octets[2] + "." + octets[3] + ".nip.io";
    }

    // --- Internal helpers -------------------------------------------------

    private static int[] parseIPv4(String host) {
        if (host == null || host.isEmpty()) return null;
        String[] parts = host.trim().split("\\.");
        if (parts.length != 4) return null;
        int[] octets = new int[4];
        try {
            for (int i = 0; i < 4; i++) {
                int octet = Integer.parseInt(parts[i].trim());
                if (octet < 0 || octet > 255) return null;
                octets[i] = octet;
            }
            return octets;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static String encodeDecimal(int[] octets) {
        long d = 0;
        for (int i = 0; i < 4; i++) {
            d = d * 256 + octets[i];
        }
        return String.valueOf(d);
    }

    private static String encodeHexDword(int[] octets) {
        long d = 0;
        for (int i = 0; i < 4; i++) {
            d = d * 256 + octets[i];
        }
        return "0x" + String.format("%08x", d);
    }

    private static String encodeDottedHex(int[] octets) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 4; i++) {
            if (i > 0) sb.append('.');
            sb.append("0x").append(Integer.toHexString(octets[i]));
        }
        return sb.toString();
    }

    private static String encodeOctal(int[] octets) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 4; i++) {
            if (i > 0) sb.append('.');
            String oct = Integer.toOctalString(octets[i]);
            // Ensure a leading 0 for non-zero octets to emphasize octal form
            if (oct.length() > 0 && oct.charAt(0) != '0') {
                sb.append('0');
            }
            sb.append(oct);
        }
        return sb.toString();
    }

    private static String encodeLeadingZero(int[] octets) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 4; i++) {
            if (i > 0) sb.append('.');
            sb.append(String.format("%03d", octets[i]));
        }
        return sb.toString();
    }
}
