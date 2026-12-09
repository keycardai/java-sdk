package ai.keycard.oauth;

import java.util.Comparator;

/**
 * Case folding over ASCII letters only. Token types, header names, hosts and {@code localhost}
 * compare this way. {@link String#equalsIgnoreCase} and {@link String#toLowerCase} also fold
 * non-ASCII letters, such as U+212A KELVIN SIGN to {@code k}, so they would match a look-alike.
 */
final class Ascii {

    /** Orders strings by their ASCII-lowercased form. */
    static final Comparator<String> CASE_INSENSITIVE_ORDER = (a, b) -> {
        int n = Math.min(a.length(), b.length());
        for (int i = 0; i < n; i++) {
            int d = lower(a.charAt(i)) - lower(b.charAt(i));
            if (d != 0) {
                return d;
            }
        }
        return a.length() - b.length();
    };

    private Ascii() {}

    static char lower(char c) {
        return c >= 'A' && c <= 'Z' ? (char) (c + ('a' - 'A')) : c;
    }

    static String toLowerCase(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            out.append(lower(s.charAt(i)));
        }
        return out.toString();
    }

    static boolean equalsIgnoreCase(String a, String b) {
        return CASE_INSENSITIVE_ORDER.compare(a, b) == 0;
    }
}
