package com.github.vortexvpn.tunnel;

import static com.github.vortexvpn.tunnel.VortexLogManager.ErrorCode.PAYLOAD_INVALID;

import com.github.vortexvpn.tunnel.LocalTunnelEngine.TunnelException;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Token expansion and write boundaries. Never modifies the text saved in the profile. */
final class V2RayTemplate {
    static final int LIMIT = 65536;
    private static final int MAX_ALTERNATIVES = 32;
    private static final int MAX_STAGES = 64;
    private static final int MAX_SPLITS = 512;
    private static final String EOL = "(?:\\r\\n|\\n\\r|\\r(?!\\n)|\\n(?!\\r))";
    private static final Pattern END = Pattern.compile(EOL + "[ \\t]*" + EOL);
    private static final Pattern ALTERNATIVE = Pattern.compile("(?i)\\[(rotate|random)\\]");
    private static final Pattern OPTION = Pattern.compile("(?i)\\[(rotate|random)=([^\\[\\]]*)\\]");
    private static final Pattern TOKEN = Pattern.compile("(?i)\\[([a-z][a-z0-9_-]*)(?:\\*([0-9]+))?\\](?:\\*([0-9]+))?");
    private static final SecureRandom RANDOM = new SecureRandom();

    // These private markers are forbidden in input and endpoint values.
    static final String FLUSH = "\001", PAUSE = "\002", AUTH = "\003";

    interface Lookup { String value(String name) throws IOException; }
    interface Writer { void write(String segment) throws IOException, InterruptedException; }
    interface Delay { void waitOneSecond() throws InterruptedException; }

    private final List<String> alternatives;
    private final boolean shuffle;

    V2RayTemplate(String text) throws TunnelException {
        LocalTunnelEngine.validatePayloadTemplate(text);
        checkText(text);
        Matcher m = ALTERNATIVE.matcher(text);
        alternatives = new ArrayList<>();
        boolean random = false;
        int offset = 0;
        while (m.find()) {
            if (alternatives.size() >= MAX_ALTERNATIVES - 1) throw invalid();
            alternatives.add(text.substring(offset, m.start()));
            random |= "random".equalsIgnoreCase(m.group(1));
            offset = m.end();
        }
        alternatives.add(text.substring(offset));
        for (String part : alternatives) if (part.trim().isEmpty()) throw invalid();
        shuffle = random;
    }

    List<String> candidates() {
        List<String> result = new ArrayList<>(alternatives);
        if (shuffle) Collections.shuffle(result, RANDOM);
        return result;
    }

    static TunnelException invalid() {
        return new TunnelException(PAYLOAD_INVALID, "Invalid or oversized payload template");
    }

    private static void checkText(String text) throws TunnelException {
        if (text.length() > LIMIT || text.indexOf(0) >= 0 || text.contains(FLUSH)
                || text.contains(PAUSE) || text.contains(AUTH)) throw invalid();
    }

    static String choose(String input, int turn) throws TunnelException {
        checkText(input);
        Matcher match = OPTION.matcher(input);
        StringBuilder result = new StringBuilder();
        int last = 0;
        while (match.find()) {
            String[] options = match.group(2).split(";", -1);
            if (options.length > MAX_ALTERNATIVES) throw invalid();
            for (String option : options) if (option.isEmpty()) throw invalid();
            int idx = "random".equalsIgnoreCase(match.group(1))
                    ? RANDOM.nextInt(options.length) : Math.floorMod(turn, options.length);
            result.append(input, last, match.start()).append(options[idx]);
            last = match.end();
        }
        return result.append(input, last, input.length()).toString();
    }

    static String selectEndpoint(String input, int turn) throws TunnelException {
        if (input.length() > 4096) throw invalid();
        String selected = input;
        if (ALTERNATIVE.matcher(input).find()) {
            List<String> choices = new V2RayTemplate(input).candidates();
            selected = choices.get(Math.floorMod(turn, choices.size()));
        }
        return choose(selected, turn);
    }

    static String endpoint(String input, int turn, Lookup lookup) throws IOException {
        String value = expand(selectEndpoint(input, turn), lookup);
        if (value.length() > 4096 || value.chars().anyMatch(Character::isISOControl)) throw invalid();
        return value;
    }

    private static String expand(String text, Lookup lookup) throws IOException {
        Matcher token = TOKEN.matcher(text);
        StringBuilder result = new StringBuilder();
        int last = 0;
        while (token.find()) {
            result.append(text, last, token.start());
            String name = token.group(1).toLowerCase(Locale.ROOT).replace('-', '_');
            String value = lookup.value(name);
            if (value == null || token.group(2) != null && token.group(3) != null) throw invalid();
            String number = token.group(2) != null ? token.group(2) : token.group(3);
            int count = 1;
            if (number != null) {
                if (number.length() > 5) throw invalid();
                count = Integer.parseInt(number);
                if (count < 1 || count > LIMIT) throw invalid();
            }
            if (result.length() + (long) value.length() * count > LIMIT) throw invalid();
            if (!value.isEmpty()) for (int n = 0; n < count; n++) result.append(value);
            last = token.end();
        }
        result.append(text, last, text.length());
        if (result.length() > LIMIT) throw invalid();
        return result.toString();
    }

    static List<String> stages(String input, int turn, Lookup lookup) throws IOException {
        String text = choose(input, turn).replace("\\r", "\r").replace("\\n", "\n");
        String expanded = expand(text, name -> switch (name) {
            case "crlf" -> "\r\n";
            case "lfcr" -> "\n\r";
            case "cr" -> "\r";
            case "lf" -> "\n";
            case "split", "splitnodelay", "instant_split" -> FLUSH;
            case "delay", "delay_split", "split_delay" -> PAUSE;
            case "auth" -> AUTH;
            default -> lookup.value(name);
        });
        return splitStages(expanded);
    }

    static List<String> splitStages(String expanded) throws IOException {
        String wire = unmarked(expanded);
        if (expanded.length() - wire.length() > MAX_SPLITS
                || wire.getBytes(StandardCharsets.UTF_8).length > LIMIT) throw invalid();

        // Find boundaries in the actual bytes, so CR [split] LF is one
        // newline. Map the offsets back to the original write boundaries.
        int[] positions = null;
        if (expanded.length() != wire.length()) {
            positions = new int[wire.length()];
            for (int i = 0, pos = 0; i < expanded.length(); i++) {
                if (!marker(expanded.charAt(i))) positions[pos++] = i;
            }
        }
        List<String> headers = new ArrayList<>();
        Matcher boundary = END.matcher(wire);
        int start = 0;
        while (boundary.find()) {
            int from = positions == null ? boundary.start() : positions[boundary.start()];
            int end = positions == null ? boundary.end() : positions[boundary.end() - 1] + 1;
            String header = expanded.substring(start, from);
            if (!unmarked(header).trim().isEmpty()) {
                String terminator = expanded.substring(from, end);
                if (!boundary.group().equals("\r\n\r\n")) {
                    // The listener expects CRLFCRLF even for LF-only templates.
                    String splits = terminator.replaceAll("[\\r\\n \\t]", "");
                    terminator = "\r\n" + splits + "\r\n";
                }
                headers.add(header + terminator);
                if (headers.size() > MAX_STAGES) throw invalid();
            }
            start = end;
        }
        String rest = expanded.substring(start);
        String tail = unmarked(rest);
        if (!tail.trim().isEmpty()) {
            int end = rest.length();
            while (end > 0 && marker(rest.charAt(end - 1))) end--;
            if (tail.endsWith("\r\n")) {
                headers.add(rest.substring(0, end) + "\r\n");
            } else {
                if (tail.endsWith("\n\r")) {
                    end--;
                    while (end > 0 && marker(rest.charAt(end - 1))) end--;
                    end--;
                } else if (tail.endsWith("\r") || tail.endsWith("\n")) end--;
                headers.add(rest.substring(0, end) + "\r\n\r\n");
            }
        }
        if (headers.isEmpty() || headers.size() > MAX_STAGES) throw invalid();
        return headers;
    }

    private static boolean marker(char c) {
        return c == FLUSH.charAt(0) || c == PAUSE.charAt(0);
    }

    static String unmarked(String text) {
        return text.replace(FLUSH, "").replace(PAUSE, "");
    }

    static void send(String stage, boolean previous, Writer writer, Delay delay)
            throws IOException, InterruptedException {
        int start = 0;
        boolean pause = false;
        for (int i = 0; i <= stage.length(); i++) {
            if (i != stage.length() && !marker(stage.charAt(i))) continue;
            if (i > start) {
                if (previous && pause) delay.waitOneSecond();
                writer.write(stage.substring(start, i));
                previous = true;
                pause = false;
            }
            if (i < stage.length() && stage.charAt(i) == PAUSE.charAt(0)) pause = true;
            start = i + 1;
        }
    }
}
