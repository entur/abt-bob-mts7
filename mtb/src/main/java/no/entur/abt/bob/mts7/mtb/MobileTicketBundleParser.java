package no.entur.abt.bob.mts7.mtb;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectReader;
import com.fasterxml.jackson.dataformat.cbor.CBORParser;
import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

/**
 * Parse the CBOR encoded Mobile Ticket Bundle (the output of the 'get (next) data' command) into a {@linkplain MobileTicketBundle}.
 * <p>
 * Instances are thread safe, so a single instance can be shared by all threads. Instances are also cheap to create, as long as the CBOR mapper is shared.
 */

public class MobileTicketBundleParser {

	protected final CBORMapper cborMapper;

	protected final ObjectReader mobileTicketBundleReader;
	protected final ObjectReader majorVersionReader;
	protected final ObjectReader issuerSignedTicketBundleReader;
	protected final ObjectReader protectedHeaderReader;

	protected final MobileTicketBundleWriter writer = new MobileTicketBundleWriter();

	public MobileTicketBundleParser() {
		this(new CBORMapper());
	}

	public MobileTicketBundleParser(CBORMapper cborMapper) {
		this.cborMapper = cborMapper;

		this.mobileTicketBundleReader = cborMapper.readerFor(JsonNode.class)
				.with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
				.with(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY);
		this.majorVersionReader = cborMapper.readerFor(String.class).with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
		this.issuerSignedTicketBundleReader = cborMapper.readerFor(JsonNode.class);
		this.protectedHeaderReader = cborMapper.readerFor(IssuerSignatureProtectedHeader.class).with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
	}

	public CBORMapper getCborMapper() {
		return cborMapper;
	}

	public MobileTicketBundle parse(byte[] content) throws IOException {
		if (content == null || content.length == 0) {
			throw new IOException("Expected Mobile Ticket Bundle");
		}

		// stream the outer map so unknown fields are skipped without retaining tree nodes,
		// duplicate or non-text container keys are rejected, and v/p must be untagged CBOR byte strings
		byte[] p = null;
		byte[] v = null;
		try (JsonParser parser = mobileTicketBundleReader.createParser(content)) {
			JsonToken token = parser.nextToken();
			if (token != JsonToken.START_OBJECT) {
				// CBOR null or non-map
				throw new IOException("Expected Mobile Ticket Bundle");
			}
			rejectCborTag(parser, content, "Mobile Ticket Bundle");

			Set<String> seenFields = new HashSet<>();
			do {
				token = parser.nextToken();
				if (token == JsonToken.END_OBJECT) {
					break;
				}
				if (token != JsonToken.FIELD_NAME) {
					throw new IOException("Expected field name in Mobile Ticket Bundle, not " + token);
				}
				String fieldName = readFieldName(parser, content, seenFields, "Mobile Ticket Bundle");
				JsonToken valueToken = parser.nextToken();
				if (valueToken == null) {
					throw new IOException("Unexpected end of Mobile Ticket Bundle");
				}
				if ("p".equals(fieldName)) {
					p = readByteString(parser, content, valueToken, "Issuer Signed Ticket Bundle (p)");
				} else if ("v".equals(fieldName)) {
					v = readByteString(parser, content, valueToken, "major version (v)");
				} else {
					parser.skipChildren();
				}
			} while (true);

			if (parser.nextToken() != null) {
				throw new IOException("Unexpected trailing data in Mobile Ticket Bundle");
			}
		}

		if (p == null) {
			throw new IOException("Expected Issuer Signed Ticket Bundle (p)");
		}

		String majorVersion = null;
		if (v != null) {
			majorVersion = parseMajorVersion(v);
		}

		byte[][] elements = readElements(p);

		// MTS1 section 2.3: the issuer signs the array in the same representation (length encoding) as it assembles it, which the first byte tells
		CborArrayLengthEncoding arrayLengthEncoding = CborArrayLengthEncoding.of(p[0]);
		if (arrayLengthEncoding == null) {
			throw new IOException("Expected an array as the Issuer Signed Ticket Bundle");
		}
		verifyReproducible(p, elements, arrayLengthEncoding);

		byte[][] signedElements = new byte[elements.length - 1][];
		System.arraycopy(elements, 0, signedElements, 0, signedElements.length);
		byte[] signature = elements[elements.length - 1];
		return new MobileTicketBundle(majorVersion, signedElements, signature, parseIssuerSignatureProtectedHeader(signedElements), arrayLengthEncoding);
	}

	/**
	 * Parse the CBOR encoded major version (v), which MTS1 requires to be a text string.
	 *
	 * @param v the CBOR encoded major version
	 * @return the major version string
	 * @throws IOException if v is not a single untagged CBOR text string
	 */

	protected String parseMajorVersion(byte[] v) throws IOException {
		if (v == null || v.length == 0) {
			throw new IOException("Expected major version (v) to be a text string");
		}
		try (JsonParser parser = majorVersionReader.createParser(v)) {
			JsonToken token = parser.nextToken();
			String majorVersion = readTextString(parser, v, token, "major version (v)");
			if (parser.nextToken() != null) {
				throw new IOException("Unexpected trailing data in major version (v)");
			}
			return majorVersion;
		}
	}

	/**
	 * Read the elements of the Issuer Signed Ticket Bundle, which MTS1 requires to be byte strings.
	 *
	 * @param p the encoded Issuer Signed Ticket Bundle
	 * @return the content of the byte strings
	 * @throws IOException if the bundle is not an array of at least two byte strings
	 */

	protected byte[][] readElements(byte[] p) throws IOException {
		if (p == null || p.length == 0) {
			throw new IOException("Expected an array as the Issuer Signed Ticket Bundle");
		}
		List<byte[]> elements = new ArrayList<>();
		try (JsonParser parser = issuerSignedTicketBundleReader.createParser(p)) {
			JsonToken token = parser.nextToken();
			if (token != JsonToken.START_ARRAY) {
				throw new IOException("Expected an array as the Issuer Signed Ticket Bundle");
			}
			rejectCborTag(parser, p, "Issuer Signed Ticket Bundle");
			do {
				token = parser.nextToken();
				if (token == JsonToken.END_ARRAY) {
					break;
				}
				if (token == null) {
					throw new IOException("Unexpected end of Issuer Signed Ticket Bundle");
				}
				elements.add(readByteString(parser, p, token, "Issuer Signed Ticket Bundle element"));
			} while (true);

			if (parser.nextToken() != null) {
				throw new IOException("Unexpected data after the Issuer Signed Ticket Bundle");
			}
		}
		if (elements.size() < 2) {
			throw new IOException("Expected at least one signed element and the signature in the Issuer Signed Ticket Bundle");
		}
		return elements.toArray(new byte[elements.size()][]);
	}

	private static String readFieldName(JsonParser parser, byte[] source, Set<String> seenFields, String containerDescription) throws IOException {
		rejectCborTag(parser, source, "field name in " + containerDescription);
		int initial = initialByte(parser, source);
		if (initial >= 0 && (initial & 0xE0) != 0x60) {
			throw new IOException("Expected text string field name in " + containerDescription);
		}
		String fieldName = parser.currentName();
		if (!seenFields.add(fieldName)) {
			throw new IOException("Duplicate field '" + fieldName + "' in " + containerDescription);
		}
		return fieldName;
	}

	private static byte[] readByteString(JsonParser parser, byte[] source, JsonToken token, String description) throws IOException {
		if (token != JsonToken.VALUE_EMBEDDED_OBJECT) {
			throw new IOException("Expected " + description + " to be a byte string, not " + token);
		}
		rejectCborTag(parser, source, description);
		Object embedded = parser.getEmbeddedObject();
		if (!(embedded instanceof byte[])) {
			throw new IOException("Expected " + description + " to be a byte string, not "
					+ (embedded != null ? embedded.getClass().getSimpleName() : "null"));
		}
		return (byte[]) embedded;
	}

	private static String readTextString(JsonParser parser, byte[] source, JsonToken token, String description) throws IOException {
		if (token != JsonToken.VALUE_STRING) {
			throw new IOException("Expected " + description + " to be a text string, not " + token);
		}
		rejectCborTag(parser, source, description);
		return parser.getText();
	}

	private static String readMinorVersion(JsonParser parser, byte[] source, JsonToken token) throws IOException {
		if (token != JsonToken.VALUE_STRING && token != JsonToken.VALUE_NUMBER_INT) {
			throw new IOException("Expected minor version (miv) to be a text string or integer, not " + token);
		}
		rejectCborTag(parser, source, "minor version (miv)");
		if (token == JsonToken.VALUE_NUMBER_INT) {
			int initial = initialByte(parser, source);
			if (initial >= 0 && (initial & 0xE0) != 0x00 && (initial & 0xE0) != 0x20) {
				throw new IOException("Expected minor version (miv) to be a text string or integer");
			}
		}
		return parser.getText();
	}

	private static void rejectCborTag(JsonParser parser, byte[] source, String description) throws IOException {
		if (parser instanceof CBORParser) {
			CBORParser cborParser = (CBORParser) parser;
			CBORParser.TagList tags = cborParser.getCurrentTags();
			if (tags != null && !tags.isEmpty()) {
				throw new IOException("Unexpected CBOR tag " + cborParser.getCurrentTag() + " on " + description);
			}
			int initial = initialByte(parser, source);
			if (initial >= 0 && (initial & 0xE0) == 0xC0) {
				throw new IOException("Unexpected CBOR tag on " + description);
			}
		}
	}

	private static int initialByte(JsonParser parser, byte[] source) {
		if (parser instanceof CBORParser) {
			long offset = parser.currentTokenLocation().getByteOffset();
			if (offset >= 0 && offset < source.length) {
				return source[(int) offset] & 0xFF;
			}
		}
		return -1;
	}

	/**
	 * Check that the Issuer Signed Ticket Bundle is encoded exactly as the writer encodes its elements with its length encoding. Jackson only gives the values
	 * of the elements, so this makes sure that the signed data (see {@linkplain MobileTicketBundle#getSignedData()}) is the data which the issuer signed.
	 *
	 * @param p                   the encoded Issuer Signed Ticket Bundle
	 * @param elements            the decoded elements
	 * @param arrayLengthEncoding the length encoding of the array
	 * @throws UnsupportedElementEncodingException if the elements are encoded in another way
	 * @throws IOException                         if there is data after the array
	 */

	protected void verifyReproducible(byte[] p, byte[][] elements, CborArrayLengthEncoding arrayLengthEncoding) throws IOException {
		byte[] reproduced = writer.writeArray(elements, arrayLengthEncoding);
		if (p.length < reproduced.length || !Arrays.equals(reproduced, Arrays.copyOf(p, reproduced.length))) {
			throw new UnsupportedElementEncodingException(
					"The elements of the Issuer Signed Ticket Bundle are not encoded in the shortest form, so the data which the issuer signed is not known");
		}
		if (p.length > reproduced.length) {
			// not signed by the issuer, and not part of the bundle
			throw new IOException("Unexpected data after the Issuer Signed Ticket Bundle");
		}
	}

	/**
	 * Find the Issuer Signature Protected Header among the signed elements.
	 *
	 * @param signedElements CBOR encoded elements
	 * @return the first element which is an Issuer Signature Protected Header (with an issuer id and a key id), or null if none
	 * @throws IOException if an element could not be parsed
	 */

	protected IssuerSignatureProtectedHeader parseIssuerSignatureProtectedHeader(byte[][] signedElements) throws IOException {
		for (byte[] element : signedElements) {
			IssuerSignatureProtectedHeader header = parseProtectedHeader(element);
			if (header == null) {
				// the element is CBOR null
				continue;
			}

			// To be able to distinguish between the Issuer Signature and the Device Signature (see section 2.5) header, the Issuer Signature Protected
			// Header MUST NOT contain a did parameter.
			if (header.isDeviceSignatureProtectedHeader()) {
				continue;
			}

			// an empty value is as good as none
			if (isEmpty(header.getKid()) || isEmpty(header.getIid())) {
				continue;
			}

			return header;
		}
		return null;
	}

	private IssuerSignatureProtectedHeader parseProtectedHeader(byte[] element) throws IOException {
		if (element == null || element.length == 0) {
			throw new IOException("Expected signed element to be a CBOR map or null");
		}
		try (JsonParser parser = protectedHeaderReader.createParser(element)) {
			JsonToken token = parser.nextToken();
			if (token == JsonToken.VALUE_NULL) {
				rejectCborTag(parser, element, "signed element");
				int initial = initialByte(parser, element);
				if (initial >= 0 && initial != 0xF6) {
					throw new IOException("Expected signed element to be a CBOR map or null");
				}
				if (parser.nextToken() != null) {
					throw new IOException("Unexpected trailing data in signed element");
				}
				return null;
			}
			if (token != JsonToken.START_OBJECT) {
				throw new IOException("Expected Issuer Signature Protected Header to be a map, not " + token);
			}
			rejectCborTag(parser, element, "Issuer Signature Protected Header");

			Set<String> seenFields = new HashSet<>();
			IssuerSignatureProtectedHeader header = new IssuerSignatureProtectedHeader();
			do {
				token = parser.nextToken();
				if (token == JsonToken.END_OBJECT) {
					break;
				}
				if (token != JsonToken.FIELD_NAME) {
					throw new IOException("Expected field name in Issuer Signature Protected Header, not " + token);
				}
				String fieldName = readFieldName(parser, element, seenFields, "Issuer Signature Protected Header");
				JsonToken valueToken = parser.nextToken();
				if (valueToken == null) {
					throw new IOException("Unexpected end of Issuer Signature Protected Header");
				}
				switch (fieldName) {
				case "alg":
					header.setAlg(readTextString(parser, element, valueToken, "Signature Algorithm (alg)"));
					break;
				case "iid":
					header.setIid(readTextString(parser, element, valueToken, "Issuer Identifier (iid)"));
					break;
				case "kid":
					header.setKid(readTextString(parser, element, valueToken, "Key Identifier (kid)"));
					break;
				case "miv":
					header.setMiv(readMinorVersion(parser, element, valueToken));
					break;
				case "exp":
					header.setExp(readTextString(parser, element, valueToken, "Signature Expiry (exp)"));
					break;
				case "nbf":
					header.setNbf(readTextString(parser, element, valueToken, "Signature Inception (nbf)"));
					break;
				case "dsp":
					header.setDsp(readTextString(parser, element, valueToken, "Device Signature Provider (dsp)"));
					break;
				case "dsi":
					header.setDsi(readTextString(parser, element, valueToken, "Device Signature Identifier (dsi)"));
					break;
				case "did":
					header.setDid(readTextString(parser, element, valueToken, "Device Identifier (did)"));
					break;
				case "tpk":
					header.setTpk(readTokenPublicKey(parser, element, valueToken));
					break;
				default:
					parser.skipChildren();
					break;
				}
			} while (true);

			if (parser.nextToken() != null) {
				throw new IOException("Unexpected trailing data in Issuer Signature Protected Header");
			}
			return header;
		}
	}

	private static TokenPublicKey readTokenPublicKey(JsonParser parser, byte[] source, JsonToken token) throws IOException {
		if (token != JsonToken.START_OBJECT) {
			throw new IOException("Expected Token Public Key (tpk) to be a map, not " + token);
		}
		rejectCborTag(parser, source, "Token Public Key (tpk)");

		Set<String> seenFields = new HashSet<>();
		TokenPublicKey tpk = new TokenPublicKey();
		do {
			token = parser.nextToken();
			if (token == JsonToken.END_OBJECT) {
				break;
			}
			if (token != JsonToken.FIELD_NAME) {
				throw new IOException("Expected field name in Token Public Key (tpk), not " + token);
			}
			String fieldName = readFieldName(parser, source, seenFields, "Token Public Key (tpk)");
			JsonToken valueToken = parser.nextToken();
			if (valueToken == null) {
				throw new IOException("Unexpected end of Token Public Key (tpk)");
			}
			switch (fieldName) {
			case "kty":
				tpk.setKty(readTextString(parser, source, valueToken, "Token Public Key kty"));
				break;
			case "n":
				tpk.setN(readTextString(parser, source, valueToken, "Token Public Key n"));
				break;
			case "e":
				tpk.setE(readTextString(parser, source, valueToken, "Token Public Key e"));
				break;
			case "crv":
				tpk.setCrv(readTextString(parser, source, valueToken, "Token Public Key crv"));
				break;
			case "x":
				tpk.setX(readTextString(parser, source, valueToken, "Token Public Key x"));
				break;
			case "y":
				tpk.setY(readTextString(parser, source, valueToken, "Token Public Key y"));
				break;
			default:
				parser.skipChildren();
				break;
			}
		} while (true);

		return tpk;
	}

	private static boolean isEmpty(String value) {
		return value == null || value.isEmpty();
	}

}
