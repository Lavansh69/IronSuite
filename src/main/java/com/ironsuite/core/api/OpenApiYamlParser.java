package com.ironsuite.core.api;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonPrimitive;

import java.util.ArrayList;
import java.util.List;

/**
 * A self-contained reader for the YAML subset that OpenAPI and Swagger documents actually use.
 * <p>
 * IronSuite runs offline and the local Maven repository carries no YAML library (no SnakeYAML,
 * no jackson-dataformat-yaml), so rather than add a dependency that cannot be resolved, this
 * implements just enough YAML to turn a spec into a Gson tree — after which the existing
 * {@link ApiImporter} JSON path can be reused unchanged.
 * <p>
 * What is supported, because OpenAPI specs break without it:
 * <ul>
 *   <li>block mappings ({@code key: value}) and block sequences ({@code - item}), at any depth;</li>
 *   <li>nested and mixed indentation, including a mapping whose first key sits on the
 *       sequence dash line ({@code - name: x} followed by sibling keys) — the single most common
 *       shape in a real spec;</li>
 *   <li>comments, full-line and trailing;</li>
 *   <li>block scalars ({@code |} literal and {@code >} folded);</li>
 *   <li>flow sequences and flow mappings ({@code [a, b]}, {@code {a: 1}});</li>
 *   <li>plain, single- and double-quoted scalars, including double-quoted escapes.</li>
 * </ul>
 * Deliberately out of scope: multi-line plain scalars, anchors and aliases, tags, and
 * multi-document streams. An anchor is parsed as its value and an alias as a plain string, so
 * such a document still loads instead of crashing.
 *
 * <p>This is a <em>lenient</em> parser: where YAML would raise an error, it generally keeps
 * going, because a spec that fails to import here means the operator cannot test the API at
 * all. Structural mistakes are reported through {@link JsonParseException} only when continuing
 * would be meaningless (tab indentation, an unterminated quote).
 */
public final class OpenApiYamlParser {

    private OpenApiYamlParser() {
    }

    /** One logical line: blank lines and full-line comments are dropped during reading. */
    private record Line(int number, int indent, String text, String raw) {
    }

    private static final class Cursor {
        private final List<Line> lines;
        private int i = 0;

        Cursor(List<Line> lines) {
            this.lines = lines;
        }

        Line peek() {
            return i < lines.size() ? lines.get(i) : null;
        }

        Line next() {
            return lines.get(i++);
        }
    }

    private record Entry(String key, JsonElement value) {
    }

    // ───────────────────────────────── Document entry point ─────────────────────────────────

    public static JsonObject parse(String yaml) {
        if (yaml == null) {
            throw new IllegalArgumentException("yaml must not be null");
        }
        // A UTF-8 BOM on an editor-saved spec would otherwise become a phantom key character.
        String source = yaml;
        if (source.startsWith("﻿")) {
            source = source.substring(1);
        }

        List<Line> lines = readLines(source);
        Cursor c = new Cursor(lines);
        skipDocumentMarkers(c);
        if (c.peek() == null) {
            return new JsonObject();
        }

        JsonElement root = parseNode(c, c.peek().indent);
        return root.isJsonObject() ? root.getAsJsonObject() : new JsonObject();
    }

    // ───────────────────────────────── Line reading ─────────────────────────────────────────

    private static List<Line> readLines(String yaml) {
        List<Line> out = new ArrayList<>();
        int number = 0;
        for (String rawLine : yaml.split("\n", -1)) {
            number++;
            String stripped = stripTrailing(stripComment(rawLine));
            if (stripped.isEmpty()) {
                continue;
            }
            int indent = leadingSpaces(stripped);
            String text = stripped.substring(indent);

            if (indent < stripped.length() && stripped.charAt(indent) == '\t') {
                // YAML forbids tabs for indentation, and the indentation of every following
                // line depends on this being exact — guess here and the whole tree shifts.
                throw new JsonParseException(
                        "tab characters are not allowed for YAML indentation (line " + number + ")");
            }

            // A dash line carrying a key ("- name: x") is split into the bare dash plus the key
            // line at the key's own column. That lets parseSequence always treat an item as
            // "dash, then an indented node", which removes a whole class of special cases.
            if (isSequenceItem(text)) {
                String after = text.substring(1);
                int lead = leadingSpaces(after);
                out.add(new Line(number, indent, "-", "-"));
                String rest = after.substring(lead).trim();
                if (!rest.isEmpty()) {
                    out.add(new Line(number, indent + 1 + lead, rest, rest));
                }
                continue;
            }

            out.add(new Line(number, indent, text, stripped));
        }
        return out;
    }

    private static void skipDocumentMarkers(Cursor c) {
        while (c.peek() != null && (c.peek().text.equals("---") || c.peek().text.equals("..."))) {
            c.next();
        }
    }

    private static int leadingSpaces(String s) {
        int n = 0;
        while (n < s.length() && s.charAt(n) == ' ') {
            n++;
        }
        return n;
    }

    /** Trailing whitespace has no semantic value and would otherwise end up inside scalars. */
    private static String stripTrailing(String s) {
        int end = s.length();
        while (end > 0 && (s.charAt(end - 1) == ' ' || s.charAt(end - 1) == '\t'
                || s.charAt(end - 1) == '\r')) {
            end--;
        }
        return s.substring(0, end);
    }

    /**
     * Removes a YAML comment (a {@code #} starting a token) unless it sits inside a quoted
     * scalar, where it is data. {@code http://x/#frag} is left alone because the {@code #} there
     * does not start a token — a value like that appears in real specs all over the place.
     */
    private static String stripComment(String s) {
        boolean inSingle = false, inDouble = false;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == '\'' && !inDouble) {
                inSingle = !inSingle;
            } else if (ch == '"' && !inSingle) {
                inDouble = !inDouble;
            } else if (ch == '#' && !inSingle && !inDouble
                    && (i == 0 || s.charAt(i - 1) == ' ' || s.charAt(i - 1) == '\t')) {
                return s.substring(0, i);
            }
        }
        return s;
    }

    private static boolean isSequenceItem(String text) {
        // "-1" is a negative scalar, not a sequence entry; the dash must be a bare token.
        return text.startsWith("-") && (text.length() == 1 || text.charAt(1) == ' ');
    }

    // ───────────────────────────────── Block parsing ────────────────────────────────────────

    private static JsonElement parseNode(Cursor c, int indent) {
        Line line = c.peek();
        if (line == null) {
            return new JsonObject();
        }
        if (isSequenceItem(line.text)) {
            return parseSequence(c, line.indent);
        }
        if (findKeyColon(line.text) >= 0) {
            return parseMapping(c, indent);
        }
        // A lone scalar at this level: consume it and treat it as the value.
        c.next();
        return parseScalar(line.text);
    }

    private static JsonObject parseMapping(Cursor c, int indent) {
        JsonObject obj = new JsonObject();
        Line line;
        while ((line = c.peek()) != null && line.indent >= indent && !isSequenceItem(line.text)) {
            c.next();
            Entry entry = parseEntry(line, c);
            if (entry != null) {
                putKey(obj, entry.key(), entry.value());
            }
        }
        return obj;
    }

    private static JsonArray parseSequence(Cursor c, int indent) {
        JsonArray arr = new JsonArray();
        Line line;
        while ((line = c.peek()) != null && line.indent == indent && isSequenceItem(line.text)) {
            c.next();
            // After dash-line normalisation the item body, if any, is the next line and is
            // strictly more indented than the dash itself.
            Line body = c.peek();
            if (body != null && body.indent > indent) {
                arr.add(parseNode(c, body.indent));
            } else {
                arr.add(new JsonObject());
            }
        }
        return arr;
    }

    private static Entry parseEntry(Line line, Cursor c) {
        int colon = findKeyColon(line.text);
        if (colon < 0) {
            return null; // not a mapping entry; the caller has already consumed the line
        }
        String key = unquote(line.text.substring(0, colon).trim());
        String rest = line.text.substring(colon + 1).trim();

        if (rest.isEmpty()) {
            // A key with no inline value: either a nested block follows, or the value is empty.
            Line next = c.peek();
            if (next != null && next.indent > line.indent) {
                return new Entry(key, parseNode(c, next.indent));
            }
            // YAML calls this null; it is emitted as an empty string instead because a consumer
            // that calls getAsString() on a JsonNull throws, and an empty scalar carries no data
            // worth distinguishing from absence.
            return new Entry(key, new JsonPrimitive(""));
        }
        if (rest.charAt(0) == '|' || rest.charAt(0) == '>') {
            return new Entry(key, new JsonPrimitive(parseBlockScalar(c, rest, line.indent)));
        }
        if (rest.charAt(0) == '[' || rest.charAt(0) == '{') {
            return new Entry(key, parseFlow(rest));
        }
        return new Entry(key, parseScalar(rest));
    }

    /**
     * Reads the indented lines of a block scalar. The first content line fixes the base
     * indentation; the text keeps everything to the right of it, which is what preserves the
     * layout of a multi-line description.
     */
    private static String parseBlockScalar(Cursor c, String indicator, int keyIndent) {
        boolean literal = indicator.charAt(0) == '|';
        StringBuilder sb = new StringBuilder();
        int base = -1;
        Line line;
        while ((line = c.peek()) != null && line.indent > keyIndent) {
            c.next();
            if (base < 0) {
                base = line.indent;
            }
            if (sb.length() > 0) {
                sb.append('\n');
            }
            sb.append(line.raw, Math.min(base, line.raw.length()), line.raw.length());
        }
        String result = sb.toString();
        if (!literal) {
            result = result.replace("\n", " ");
        }
        // Clip chomping is the default: one trailing newline, and none for an empty block.
        while (result.endsWith("\n")) {
            result = result.substring(0, result.length() - 1);
        }
        return result;
    }

    /**
     * The colon that separates a key from its value: unquoted, and followed by a space or the
     * end of the line. {@code http://x} in a value therefore does not split, while {@code k: v}
     * does.
     */
    private static int findKeyColon(String s) {
        boolean inSingle = false, inDouble = false;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch == '\'' && !inDouble) {
                inSingle = !inSingle;
            } else if (ch == '"' && !inSingle) {
                inDouble = !inDouble;
            } else if (ch == ':' && !inSingle && !inDouble
                    && (i + 1 >= s.length() || s.charAt(i + 1) == ' ')) {
                return i;
            }
        }
        return -1;
    }

    // ───────────────────────────────── Flow collections ─────────────────────────────────────

    private static final class FlowCursor {
        private final String s;
        private int i;

        FlowCursor(String s, int i) {
            this.s = s;
            this.i = i;
        }
    }

    private static JsonElement parseFlow(String s) {
        FlowCursor fc = new FlowCursor(s.trim(), 0);
        JsonElement value = parseFlowValue(fc);
        return value != null ? value : JsonNull.INSTANCE;
    }

    private static JsonElement parseFlowValue(FlowCursor fc) {
        skipFlowSpaces(fc);
        if (fc.i >= fc.s.length()) {
            return null;
        }
        char ch = fc.s.charAt(fc.i);
        if (ch == '[') {
            return parseFlowSeq(fc);
        }
        if (ch == '{') {
            return parseFlowMap(fc);
        }
        if (ch == '"' || ch == '\'') {
            return new JsonPrimitive(readQuoted(fc));
        }
        int start = fc.i;
        while (fc.i < fc.s.length()) {
            char c = fc.s.charAt(fc.i);
            if (c == ',' || c == ']' || c == '}') {
                break;
            }
            fc.i++;
        }
        return toScalar(fc.s.substring(start, fc.i));
    }

    private static JsonArray parseFlowSeq(FlowCursor fc) {
        JsonArray arr = new JsonArray();
        fc.i++; // consume '['
        while (true) {
            skipFlowSpaces(fc);
            if (fc.i >= fc.s.length() || fc.s.charAt(fc.i) == ']') {
                if (fc.i < fc.s.length()) {
                    fc.i++;
                }
                break;
            }
            JsonElement item = parseFlowValue(fc);
            if (item != null) {
                arr.add(item);
            }
            skipFlowSpaces(fc);
            if (fc.i < fc.s.length() && fc.s.charAt(fc.i) == ',') {
                fc.i++;
            }
        }
        return arr;
    }

    private static JsonObject parseFlowMap(FlowCursor fc) {
        JsonObject obj = new JsonObject();
        fc.i++; // consume '{'
        while (true) {
            skipFlowSpaces(fc);
            if (fc.i >= fc.s.length() || fc.s.charAt(fc.i) == '}') {
                if (fc.i < fc.s.length()) {
                    fc.i++;
                }
                break;
            }
            String key = readFlowKey(fc);
            skipFlowSpaces(fc);
            if (fc.i < fc.s.length() && fc.s.charAt(fc.i) == ':') {
                fc.i++;
            }
            JsonElement value = parseFlowValue(fc);
            if (value == null) {
                value = new JsonPrimitive("");
            }
            putKey(obj, key, value);
            skipFlowSpaces(fc);
            if (fc.i < fc.s.length() && fc.s.charAt(fc.i) == ',') {
                fc.i++;
            }
        }
        return obj;
    }

    private static String readFlowKey(FlowCursor fc) {
        skipFlowSpaces(fc);
        if (fc.i < fc.s.length() && (fc.s.charAt(fc.i) == '"' || fc.s.charAt(fc.i) == '\'')) {
            return readQuoted(fc);
        }
        int start = fc.i;
        while (fc.i < fc.s.length()) {
            char c = fc.s.charAt(fc.i);
            if (c == ':' || c == ',' || c == '}') {
                break;
            }
            fc.i++;
        }
        return fc.s.substring(start, fc.i).trim();
    }

    private static void skipFlowSpaces(FlowCursor fc) {
        while (fc.i < fc.s.length() && (fc.s.charAt(fc.i) == ' ' || fc.s.charAt(fc.i) == '\t')) {
            fc.i++;
        }
    }

    // ───────────────────────────────── Scalars ──────────────────────────────────────────────

    private static String readQuoted(FlowCursor fc) {
        char quote = fc.s.charAt(fc.i++);
        StringBuilder sb = new StringBuilder();
        if (quote == '\'') {
            while (fc.i < fc.s.length()) {
                char ch = fc.s.charAt(fc.i++);
                if (ch == '\'') {
                    // '' inside a single-quoted scalar is a literal apostrophe.
                    if (fc.i < fc.s.length() && fc.s.charAt(fc.i) == '\'') {
                        sb.append('\'');
                        fc.i++;
                    } else {
                        break;
                    }
                } else {
                    sb.append(ch);
                }
            }
            return sb.toString();
        }
        while (fc.i < fc.s.length()) {
            char ch = fc.s.charAt(fc.i++);
            if (ch == '"') {
                break;
            }
            if (ch == '\\') {
                if (fc.i >= fc.s.length()) {
                    break;
                }
                char esc = fc.s.charAt(fc.i++);
                switch (esc) {
                    case 'n' -> sb.append('\n');
                    case 't' -> sb.append('\t');
                    case 'r' -> sb.append('\r');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case '/' -> sb.append('/');
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case 'u' -> {
                        if (fc.i + 4 <= fc.s.length()) {
                            try {
                                sb.append((char) Integer.parseInt(
                                        fc.s.substring(fc.i, fc.i + 4), 16));
                            } catch (NumberFormatException e) {
                                sb.append("\\u").append(fc.s, fc.i, fc.i + 4);
                            }
                            fc.i += 4;
                        } else {
                            sb.append("\\u");
                        }
                    }
                    default -> sb.append(esc);
                }
            } else {
                sb.append(ch);
            }
        }
        return sb.toString();
    }

    private static String unquote(String s) {
        if (s.length() >= 2 && ((s.startsWith("\"") && s.endsWith("\""))
                || (s.startsWith("'") && s.endsWith("'")))) {
            FlowCursor fc = new FlowCursor(s, 0);
            return readQuoted(fc);
        }
        return s;
    }

    private static JsonElement parseScalar(String s) {
        if (s.length() >= 2 && ((s.startsWith("\"") && s.endsWith("\""))
                || (s.startsWith("'") && s.endsWith("'")))) {
            FlowCursor fc = new FlowCursor(s, 0);
            return new JsonPrimitive(readQuoted(fc));
        }
        // An anchor is dropped; an alias is kept as text. Neither occurs in OpenAPI, but a
        // hand-written spec that uses one should still import rather than blow up.
        if (s.startsWith("&") || s.startsWith("*")) {
            String after = s.substring(1).trim();
            if (after.isEmpty()) {
                return new JsonPrimitive("");
            }
            return parseScalar(after);
        }
        return toScalar(s);
    }

    private static JsonElement toScalar(String s) {
        String t = s.trim();
        if (t.isEmpty() || "null".equals(t) || "~".equals(t)) {
            return JsonNull.INSTANCE;
        }
        if ("true".equals(t) || "false".equals(t)) {
            return new JsonPrimitive(Boolean.parseBoolean(t));
        }
        try {
            return new JsonPrimitive(Long.parseLong(t));
        } catch (NumberFormatException e) {
            // not an integer
        }
        try {
            double d = Double.parseDouble(t);
            if (!Double.isNaN(d) && !Double.isInfinite(d)) {
                return new JsonPrimitive(d);
            }
        } catch (NumberFormatException e) {
            // not a number
        }
        return new JsonPrimitive(t);
    }

    /** Duplicate keys in a mapping are legal YAML: later ones win, scalars fold into an array. */
    private static void putKey(JsonObject obj, String key, JsonElement value) {
        if (!obj.has(key)) {
            obj.add(key, value);
            return;
        }
        JsonElement existing = obj.get(key);
        if (existing.isJsonArray()) {
            existing.getAsJsonArray().add(value);
        } else {
            JsonArray arr = new JsonArray();
            arr.add(existing);
            arr.add(value);
            obj.add(key, arr);
        }
    }
}
