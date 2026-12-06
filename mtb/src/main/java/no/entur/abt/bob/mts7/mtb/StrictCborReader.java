package no.entur.abt.bob.mts7.mtb;

import java.io.IOException;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.core.JsonLocation;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORParser;

/**
 * Decode a single CBOR data item with Jackson, accepting only the subset of CBOR which MTS1 (section 2.3) allows:
 * <ul>
 * <li>byte strings (major type 2), for nested CBOR and signatures, decoded as <code>byte[]</code>,</li>
 * <li>text strings (major type 3), which are valid UTF-8 and NFC normalised, decoded as {@linkplain String},</li>
 * <li>arrays (major type 4), decoded as {@linkplain List},</li>
 * <li>maps (major type 5) whose keys are text strings, without duplicates, decoded as {@linkplain LinkedHashMap} in the order of the encoding.</li>
 * </ul>
 * Everything else is rejected: integers, floats, simple values (including false, true, null and undefined), tags, and data after the item. Jackson converts
 * some of these to what MTS1 allows (integer and byte string keys to text), or hides them (a bignum is an integer without its tag), so the major type of each
 * data item is taken from its initial byte, not from the token of Jackson.
 * <p>
 * Not checked: whether lengths are definite and encoded in the shortest form, as MTS1 does not require it, and Jackson does not tell.
 * <p>
 * The input is not trusted: Jackson rejects lengths which are longer than the data, and both the nesting of arrays and maps and the number of data items are
 * limited. So the memory for the decoded data item is the content of its strings, which is at most the size of the data, and at most {@value #MAX_ITEMS}
 * objects. Text strings from the data are quoted in messages with {@linkplain #quote(String)}.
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

	// thread safe, and only used for parsers
	private static final CBORFactory CBOR_FACTORY = new CBORFactory();

	private final CBORParser parser;
	private final byte[] data;
	private final String description;
	private int items;

	private StrictCborReader(CBORParser parser, byte[] data, String description) {
		this.parser = parser;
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
		try (CBORParser parser = CBOR_FACTORY.createParser(data)) {
			StrictCborReader reader = new StrictCborReader(parser, data, description);
			Object item = reader.readItem(parser.nextToken(), 0);
			if (parser.nextToken() != null) {
				throw reader.fail("Unexpected data after the " + description);
			}
			return item;
		} catch (JsonProcessingException e) {
			// such as truncated data or invalid UTF-8
			throw new MobileTicketBundleValidationException(e.getOriginalMessage() + " in the " + description + at(e.getLocation()), e);
		} catch (IOException e) {
			throw new MobileTicketBundleValidationException(e.getMessage() + " in the " + description, e);
		}
	}

	private Object readItem(JsonToken token, int depth) throws IOException, MobileTicketBundleValidationException {
		if (token == null) {
			throw fail("Unexpected end of the data");
		}
		count();
		int initial = initialByte();
		if (parser.getCurrentTag() != -1 || initial >>> 5 == 6) {
			throw fail("Unexpected tag, as MTS1 (section 2.3) has none");
		}
		switch (initial >>> 5) {
		case 0:
		case 1:
			throw fail("Unexpected integer" + JSON_AS_TEXT);
		case 2:
			if (token == JsonToken.VALUE_EMBEDDED_OBJECT) {
				Object value = parser.getEmbeddedObject();
				if (value instanceof byte[]) {
					return value;
				}
			}
			break;
		case 3:
			if (token == JsonToken.VALUE_STRING) {
				return normalised(parser.getText());
			}
			break;
		case 4:
			if (token == JsonToken.START_ARRAY) {
				return readArray(depth);
			}
			break;
		case 5:
			if (token == JsonToken.START_OBJECT) {
				return readMap(depth);
			}
			break;
		default:
			throw fail("Unexpected " + describeSimpleOrFloat(initial & 0x1F) + JSON_AS_TEXT);
		}
		throw fail("Unexpected " + token + " for major type " + (initial >>> 5));
	}

	private List<Object> readArray(int depth) throws IOException, MobileTicketBundleValidationException {
		checkDepth(depth);
		List<Object> elements = new ArrayList<>();
		JsonToken token;
		while ((token = parser.nextToken()) != JsonToken.END_ARRAY) {
			elements.add(readItem(token, depth + 1));
		}
		return elements;
	}

	private Map<String, Object> readMap(int depth) throws IOException, MobileTicketBundleValidationException {
		checkDepth(depth);
		Map<String, Object> entries = new LinkedHashMap<>();
		JsonToken token;
		while ((token = parser.nextToken()) == JsonToken.FIELD_NAME) {
			count();
			// Jackson converts integer and byte string keys to text
			if (parser.getCurrentTag() != -1 || initialByte() >>> 5 != 3) {
				throw fail("Expected a text string as key, as all object keys are encoded as text strings (MTS1 section 2.3)");
			}
			String key = normalised(parser.currentName());
			if (entries.containsKey(key)) {
				throw fail("Duplicate key " + quote(key));
			}
			entries.put(key, readItem(parser.nextToken(), depth + 1));
		}
		if (token != JsonToken.END_OBJECT) {
			throw fail(token == null ? "Unexpected end of the data" : "Unexpected " + token + " in a map");
		}
		return entries;
	}

	private void count() throws MobileTicketBundleValidationException {
		if (++items > MAX_ITEMS) {
			throw fail("More than " + MAX_ITEMS + " data items");
		}
	}

	private void checkDepth(int depth) throws MobileTicketBundleValidationException {
		if (depth >= MAX_DEPTH) {
			throw fail("Arrays and maps nested deeper than " + MAX_DEPTH);
		}
	}

	private String normalised(String text) throws MobileTicketBundleValidationException {
		if (!Normalizer.isNormalized(text, Normalizer.Form.NFC)) {
			throw fail("Text string " + quote(text) + " which is not NFC normalised (MTS1 section 2.3)");
		}
		return text;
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
		for (int i = 0; i < length; i++) {
			char c = text.charAt(i);
			int type = Character.getType(c);
			if (Character.isISOControl(c) || type == Character.FORMAT || type == Character.LINE_SEPARATOR || type == Character.PARAGRAPH_SEPARATOR) {
				builder.append(String.format("\\u%04X", (int) c));
			} else {
				builder.append(c);
			}
		}
		builder.append('\'');
		if (length < text.length()) {
			builder.append("... (").append(text.length()).append(" characters)");
		}
		return builder.toString();
	}

	/**
	 * @return the initial byte of the current data item (of its first tag, if it has tags)
	 */

	private int initialByte() throws MobileTicketBundleValidationException {
		long offset = parser.currentTokenLocation().getByteOffset();
		if (offset < 0 || offset >= data.length) {
			throw fail("Unknown offset");
		}
		return data[(int) offset] & 0xFF;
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

	private MobileTicketBundleValidationException fail(String message) {
		return new MobileTicketBundleValidationException(message + " in the " + description + at(parser.currentTokenLocation()));
	}

	private static String at(JsonLocation location) {
		if (location == null || location.getByteOffset() < 0) {
			return "";
		}
		return " at offset " + location.getByteOffset();
	}

}
