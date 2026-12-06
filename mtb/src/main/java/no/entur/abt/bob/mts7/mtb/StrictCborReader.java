package no.entur.abt.bob.mts7.mtb;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Decode a single CBOR data item (RFC 8949), accepting only the subset of CBOR which MTS1 (section 2.3) allows:
 * <ul>
 * <li>byte strings (major type 2), for nested CBOR and signatures, decoded as <code>byte[]</code>,</li>
 * <li>text strings (major type 3), which are valid UTF-8 and NFC normalised, decoded as {@linkplain String},</li>
 * <li>arrays (major type 4), decoded as {@linkplain List},</li>
 * <li>maps (major type 5) whose keys are text strings, without duplicates, decoded as {@linkplain LinkedHashMap} in the order of the encoding.</li>
 * </ul>
 * Everything else is rejected: integers, floats, simple values (including false, true, null and undefined), tags, and data after the item. So is CBOR which is
 * not well-formed (RFC 8949 section 3 and appendix F), such as a length which is longer than the data, reserved additional information, a break outside an
 * indefinite length item, or a chunk of an indefinite length string which is not a definite length string of the same type. Each chunk of a text string is
 * valid UTF-8 on its own (RFC 8949 section 3.2.3).
 * <p>
 * Not checked: whether lengths are definite and encoded in the shortest form, as MTS1 does not require it.
 * <p>
 * The input is not trusted: lengths are checked against the data before anything is allocated, and both the nesting of arrays and maps and the number of data
 * items are limited. So the memory for the decoded data item is the content of its strings, which is at most the size of the data, and at most
 * {@value #MAX_ITEMS} objects. Text strings from the data are quoted in messages with {@linkplain #quote(String)}.
 */

final class StrictCborReader {

	/**
	 * The deepest nesting of arrays and maps, beyond which the item is rejected, so that the stack is bounded.
	 */

	static final int MAX_DEPTH = 64;

	/**
	 * The most data items (strings, arrays and maps, keys included) which the data item may consist of, beyond which it is rejected, so that the number of
	 * decoded objects is bounded, whatever the size of the input. The content of the strings still takes memory in proportion to the size of the input. As each
	 * data item takes at least one byte, 64 KiB of data can not have more.
	 */

	static final int MAX_ITEMS = 65_536;

	/**
	 * The most characters of a text string from the data which a message shows.
	 */

	static final int MAX_QUOTED_LENGTH = 64;

	private static final String JSON_AS_TEXT = ", as all JSON data types are encoded as text strings (MTS1 section 2.3)";

	private static final int MAJOR_TYPE_BYTE_STRING = 2;
	private static final int MAJOR_TYPE_TEXT_STRING = 3;
	// the additional information of an indefinite length string, array or map
	private static final int INDEFINITE_LENGTH = 31;
	private static final int BREAK = 0xFF;

	private final byte[] data;
	private final String description;
	private int offset;
	private int items;

	private StrictCborReader(byte[] data, String description) {
		this.data = data;
		this.description = description;
	}

	/**
	 * Decode the single CBOR data item which the data consists of.
	 *
	 * @param data        the CBOR encoded data item
	 * @param description what the data item is, for the messages
	 * @return the decoded data item: byte[], {@linkplain String}, {@linkplain List} or {@linkplain Map} (with {@linkplain String} keys)
	 * @throws MobileTicketBundleValidationException if the data is not a single data item of the subset
	 */

	static Object read(byte[] data, String description) throws MobileTicketBundleValidationException {
		if (data == null || data.length == 0) {
			throw new MobileTicketBundleValidationException("Expected " + description + ", not nothing");
		}
		StrictCborReader reader = new StrictCborReader(data, description);
		Object item = reader.readItem(0);
		if (reader.offset != data.length) {
			throw reader.fail(reader.offset, "Unexpected data after the " + description);
		}
		return item;
	}

	private Object readItem(int depth) throws MobileTicketBundleValidationException {
		int start = offset;
		int initial = readByte();
		if (initial == BREAK) {
			throw fail(start, "Unexpected break, which only ends an indefinite length string, array or map");
		}
		if (++items > MAX_ITEMS) {
			throw fail(start, "More than " + MAX_ITEMS + " data items");
		}
		int additional = initial & 0x1F;
		switch (initial >>> 5) {
		case 0:
		case 1:
			throw fail(start, "Unexpected integer" + JSON_AS_TEXT);
		case MAJOR_TYPE_BYTE_STRING:
			return readByteString(start, additional);
		case MAJOR_TYPE_TEXT_STRING:
			return readTextString(start, additional);
		case 4:
			return readArray(start, additional, depth);
		case 5:
			return readMap(start, additional, depth);
		case 6:
			throw fail(start, "Unexpected tag, as MTS1 (section 2.3) has none");
		default:
			throw fail(start, "Unexpected " + describeSimpleOrFloat(additional) + JSON_AS_TEXT);
		}
	}

	private byte[] readByteString(int start, int additional) throws MobileTicketBundleValidationException {
		if (additional != INDEFINITE_LENGTH) {
			int length = readStringLength(start, additional, "byte string");
			byte[] bytes = Arrays.copyOfRange(data, offset, offset + length);
			offset += length;
			return bytes;
		}
		ByteArrayOutputStream bytes = new ByteArrayOutputStream();
		while (!readBreak()) {
			int length = readChunkLength(MAJOR_TYPE_BYTE_STRING, "byte string");
			bytes.write(data, offset, length);
			offset += length;
		}
		return bytes.toByteArray();
	}

	private String readTextString(int start, int additional) throws MobileTicketBundleValidationException {
		String text;
		if (additional != INDEFINITE_LENGTH) {
			text = decode(start, readStringLength(start, additional, "text string"), "Invalid UTF-8 in a text string (MTS1 section 2.3)");
		} else {
			StringBuilder builder = new StringBuilder();
			while (!readBreak()) {
				int chunkStart = offset;
				builder.append(decode(chunkStart, readChunkLength(MAJOR_TYPE_TEXT_STRING, "text string"),
						"Invalid UTF-8 in a chunk of a text string, which must be valid on its own (RFC 8949 section 3.2.3)"));
			}
			text = builder.toString();
		}
		if (!Normalizer.isNormalized(text, Normalizer.Form.NFC)) {
			throw fail(start, "Text string " + quote(text) + " which is not NFC normalised (MTS1 section 2.3)");
		}
		return text;
	}

	/**
	 * Read the head of a chunk of an indefinite length string, which is a definite length string of the same major type (RFC 8949 section 3.2.3).
	 *
	 * @return the length of the chunk
	 */

	private int readChunkLength(int majorType, String type) throws MobileTicketBundleValidationException {
		int start = offset;
		int initial = readByte();
		if (initial >>> 5 != majorType || (initial & 0x1F) == INDEFINITE_LENGTH) {
			throw fail(start, "Expected a definite length " + type + " as chunk of an indefinite length " + type + " (RFC 8949 section 3.2.3)");
		}
		return readStringLength(start, initial & 0x1F, type);
	}

	private List<Object> readArray(int start, int additional, int depth) throws MobileTicketBundleValidationException {
		checkDepth(start, depth);
		// grown as the elements are decoded, not from the count, which is not trusted
		List<Object> elements = new ArrayList<>();
		if (additional == INDEFINITE_LENGTH) {
			while (!readBreak()) {
				elements.add(readItem(depth + 1));
			}
		} else {
			long count = readArgument(start, additional, "array");
			// every element takes at least one byte
			if (count < 0 || count > remaining()) {
				throw fail(start, "Array with more elements than there is data for");
			}
			for (long i = 0; i < count; i++) {
				elements.add(readItem(depth + 1));
			}
		}
		return elements;
	}

	private Map<String, Object> readMap(int start, int additional, int depth) throws MobileTicketBundleValidationException {
		checkDepth(start, depth);
		Map<String, Object> entries = new LinkedHashMap<>();
		if (additional == INDEFINITE_LENGTH) {
			while (!readBreak()) {
				readEntry(entries, depth);
			}
		} else {
			long count = readArgument(start, additional, "map");
			// every key and every value takes at least one byte
			if (count < 0 || count > remaining() / 2) {
				throw fail(start, "Map with more entries than there is data for");
			}
			for (long i = 0; i < count; i++) {
				readEntry(entries, depth);
			}
		}
		return entries;
	}

	private void readEntry(Map<String, Object> entries, int depth) throws MobileTicketBundleValidationException {
		int keyStart = offset;
		if (keyStart < data.length && (data[keyStart] & 0xFF) >>> 5 != MAJOR_TYPE_TEXT_STRING) {
			throw fail(keyStart, "Expected a text string as key, as all object keys are encoded as text strings (MTS1 section 2.3)");
		}
		String key = (String) readItem(depth + 1);
		if (entries.containsKey(key)) {
			throw fail(keyStart, "Duplicate key " + quote(key));
		}
		entries.put(key, readItem(depth + 1));
	}

	private void checkDepth(int start, int depth) throws MobileTicketBundleValidationException {
		if (depth >= MAX_DEPTH) {
			throw fail(start, "Arrays and maps nested deeper than " + MAX_DEPTH);
		}
	}

	/**
	 * @return true if the next byte is a break, which is then read
	 */

	private boolean readBreak() throws MobileTicketBundleValidationException {
		if (offset >= data.length) {
			throw fail(offset, "Unexpected end of the data");
		}
		if ((data[offset] & 0xFF) == BREAK) {
			offset++;
			return true;
		}
		return false;
	}

	private String decode(int start, int length, String message) throws MobileTicketBundleValidationException {
		String text;
		try {
			text = StandardCharsets.UTF_8.newDecoder()
					.onMalformedInput(CodingErrorAction.REPORT)
					.onUnmappableCharacter(CodingErrorAction.REPORT)
					.decode(ByteBuffer.wrap(data, offset, length))
					.toString();
		} catch (CharacterCodingException e) {
			throw fail(start, message);
		}
		offset += length;
		return text;
	}

	/**
	 * Read the length of a definite length string, which is not longer than the data, so that it fits an int.
	 */

	private int readStringLength(int start, int additional, String type) throws MobileTicketBundleValidationException {
		long length = readArgument(start, additional, type);
		if (length < 0 || length > remaining()) {
			throw fail(start, "Length of " + type + " is longer than the data");
		}
		return (int) length;
	}

	/**
	 * Read the argument of the head of a data item (RFC 8949 section 3), in any of its encodings.
	 *
	 * @return the argument, which is negative if it does not fit a signed long
	 */

	private long readArgument(int start, int additional, String type) throws MobileTicketBundleValidationException {
		if (additional < 24) {
			return additional;
		}
		switch (additional) {
		case 24:
			return readUnsigned(1);
		case 25:
			return readUnsigned(2);
		case 26:
			return readUnsigned(4);
		case 27:
			return readUnsigned(8);
		default:
			// 28 to 30 are reserved, and an indefinite length (31) is for the caller
			throw fail(start, "Malformed " + type + ", with additional information " + additional + " (RFC 8949 section 3)");
		}
	}

	private long readUnsigned(int bytes) throws MobileTicketBundleValidationException {
		if (bytes > remaining()) {
			throw fail(offset, "Unexpected end of the data");
		}
		long value = 0;
		for (int i = 0; i < bytes; i++) {
			value = (value << 8) | (data[offset++] & 0xFF);
		}
		return value;
	}

	private int readByte() throws MobileTicketBundleValidationException {
		if (offset >= data.length) {
			throw fail(offset, "Unexpected end of the data");
		}
		return data[offset++] & 0xFF;
	}

	private int remaining() {
		return data.length - offset;
	}

	/**
	 * Quote a text string from the data for a message, which may be logged: control and format characters (such as line breaks and the characters which change
	 * the direction of text) are escaped, and only the first {@value #MAX_QUOTED_LENGTH} characters are shown, with the length of the text if it is longer.
	 *
	 * @param text the text string
	 * @return the text between single quotes
	 */

	static String quote(String text) {
		int length = Math.min(text.length(), MAX_QUOTED_LENGTH);
		if (length < text.length() && Character.isHighSurrogate(text.charAt(length - 1))) {
			// not half a character
			length--;
		}
		StringBuilder builder = new StringBuilder(length + 32).append('\'');
		int i = 0;
		while (i < length) {
			// by code point, as supplementary characters (such as tags, U+E0001 and up) are format characters too
			int codePoint = text.codePointAt(i);
			int next = Math.min(i + Character.charCount(codePoint), length);
			if (isEscaped(codePoint)) {
				for (int j = i; j < next; j++) {
					builder.append(String.format("\\u%04X", (int) text.charAt(j)));
				}
			} else {
				builder.append(text, i, next);
			}
			i = next;
		}
		builder.append('\'');
		if (length < text.length()) {
			builder.append("... (").append(text.length()).append(" characters)");
		}
		return builder.toString();
	}

	private static boolean isEscaped(int codePoint) {
		switch (Character.getType(codePoint)) {
		case Character.CONTROL:
		case Character.FORMAT:
		case Character.LINE_SEPARATOR:
		case Character.PARAGRAPH_SEPARATOR:
		case Character.SURROGATE:
			return true;
		default:
			return false;
		}
	}

	private static String describeSimpleOrFloat(int additional) {
		switch (additional) {
		case 20:
			return "false";
		case 21:
			return "true";
		case 22:
			return "null";
		case 23:
			return "undefined";
		case 25:
		case 26:
		case 27:
			return "float";
		default:
			return "simple value";
		}
	}

	private MobileTicketBundleValidationException fail(int at, String message) {
		return new MobileTicketBundleValidationException(message + " in the " + description + " at offset " + at);
	}

}
