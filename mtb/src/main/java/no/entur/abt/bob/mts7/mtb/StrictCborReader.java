package no.entur.abt.bob.mts7.mtb;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Decode a single CBOR data item, accepting only the subset of CBOR which MTS1 (section 2.3) allows, and only in one encoding:
 * <ul>
 * <li>byte strings (major type 2), for nested CBOR and signatures, decoded as <code>byte[]</code>,</li>
 * <li>text strings (major type 3), which are valid UTF-8 and NFC normalised, decoded as {@linkplain String},</li>
 * <li>arrays (major type 4), decoded as {@linkplain List},</li>
 * <li>maps (major type 5) whose keys are text strings, without duplicates, decoded as {@linkplain LinkedHashMap} in the order of the encoding.</li>
 * </ul>
 * Every length is definite, and encoded in the shortest form. Everything else is rejected: integers, floats, simple values (including false, true, null and
 * undefined), tags, indefinite lengths, and data after the item.
 * <p>
 * The input is not trusted: the lengths are checked against the data before anything is allocated, and the nesting is limited.
 */

final class StrictCborReader {

	/**
	 * The deepest nesting of arrays and maps, beyond which the item is rejected, so that the stack is bounded.
	 */

	static final int MAX_DEPTH = 64;

	private final byte[] data;
	private final String description;
	private int offset;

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
	 * @throws MobileTicketBundleValidationException if the data is not a single data item of the subset, in its only encoding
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
		int majorType = initial >>> 5;
		int additional = initial & 0x1F;
		switch (majorType) {
		case 0:
		case 1:
			throw fail(start, "Unexpected integer, as all JSON data types are encoded as text strings (MTS1 section 2.3)");
		case 2:
			return readBytes(readLength(start, additional, "byte string"));
		case 3:
			return readText(start, readLength(start, additional, "text string"));
		case 4:
			return readArray(start, readLength(start, additional, "array"), depth);
		case 5:
			return readMap(start, readLength(start, additional, "map"), depth);
		case 6:
			throw fail(start, "Unexpected tag, as MTS1 (section 2.3) has none");
		default:
			throw fail(start, "Unexpected " + describeSimpleOrFloat(additional) + ", as all JSON data types are encoded as text strings (MTS1 section 2.3)");
		}
	}

	private List<Object> readArray(int start, int count, int depth) throws MobileTicketBundleValidationException {
		checkDepth(start, depth);
		// every element takes at least one byte
		if (count > remaining()) {
			throw fail(start, "Array of " + count + " elements is longer than the data");
		}
		List<Object> elements = new ArrayList<>(count);
		for (int i = 0; i < count; i++) {
			elements.add(readItem(depth + 1));
		}
		return elements;
	}

	private Map<String, Object> readMap(int start, int count, int depth) throws MobileTicketBundleValidationException {
		checkDepth(start, depth);
		// every key and every value takes at least one byte
		if (count > remaining() / 2) {
			throw fail(start, "Map of " + count + " entries is longer than the data");
		}
		Map<String, Object> entries = new LinkedHashMap<>();
		for (int i = 0; i < count; i++) {
			int keyStart = offset;
			if (keyStart < data.length && (data[keyStart] & 0xE0) != 0x60) {
				throw fail(keyStart, "Expected a text string as key, as all object keys are encoded as text strings (MTS1 section 2.3)");
			}
			String key = (String) readItem(depth + 1);
			if (entries.containsKey(key)) {
				throw fail(keyStart, "Duplicate key '" + key + "'");
			}
			entries.put(key, readItem(depth + 1));
		}
		return entries;
	}

	private void checkDepth(int start, int depth) throws MobileTicketBundleValidationException {
		if (depth >= MAX_DEPTH) {
			throw fail(start, "Arrays and maps nested deeper than " + MAX_DEPTH);
		}
	}

	private byte[] readBytes(int length) throws MobileTicketBundleValidationException {
		byte[] bytes = new byte[length];
		System.arraycopy(data, offset, bytes, 0, length);
		offset += length;
		return bytes;
	}

	private String readText(int start, int length) throws MobileTicketBundleValidationException {
		String text;
		try {
			text = StandardCharsets.UTF_8.newDecoder()
					.onMalformedInput(CodingErrorAction.REPORT)
					.onUnmappableCharacter(CodingErrorAction.REPORT)
					.decode(ByteBuffer.wrap(data, offset, length))
					.toString();
		} catch (CharacterCodingException e) {
			throw fail(start, "Text string which is not valid UTF-8 (MTS1 section 2.3)");
		}
		offset += length;
		if (!Normalizer.isNormalized(text, Normalizer.Form.NFC)) {
			throw fail(start, "Text string '" + text + "' which is not NFC normalised (MTS1 section 2.3)");
		}
		return text;
	}

	/**
	 * Read the length of a string, array or map, which must be definite, in the shortest form, and not longer than the data (for a string), so that it fits an
	 * int.
	 */

	private int readLength(int start, int additional, String type) throws MobileTicketBundleValidationException {
		long length;
		long minimum;
		if (additional < 24) {
			length = additional;
			minimum = 0;
		} else if (additional == 24) {
			length = readUnsigned(1);
			minimum = 24;
		} else if (additional == 25) {
			length = readUnsigned(2);
			minimum = 0x100;
		} else if (additional == 26) {
			length = readUnsigned(4);
			minimum = 0x10000;
		} else if (additional == 27) {
			length = readUnsigned(8);
			minimum = 0x100000000L;
		} else if (additional == 31) {
			throw fail(start, "Unexpected indefinite length " + type);
		} else {
			throw fail(start, "Malformed " + type + " length (additional information " + additional + ")");
		}
		if (length >= 0 && length < minimum) {
			throw fail(start, "Length " + length + " of " + type + " is not encoded in the shortest form");
		}
		if (length < 0 || length > remaining()) {
			// an array or map needs at least as many bytes as it has elements, a string as many as its length
			throw fail(start, "Length of " + type + " is longer than the data");
		}
		return (int) length;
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
		case 31:
			return "break";
		default:
			return "simple value";
		}
	}

	private MobileTicketBundleValidationException fail(int at, String message) {
		return new MobileTicketBundleValidationException(message + " in the " + description + " at offset " + at);
	}

}
