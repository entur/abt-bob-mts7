package no.entur.abt.bob.mts7.mtb;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import com.upokecenter.cbor.CBOREncodeOptions;
import com.upokecenter.cbor.CBORException;
import com.upokecenter.cbor.CBORObject;
import com.upokecenter.cbor.CBORType;

import no.entur.abt.bob.mts7.api.Mts8Timestamp;

/**
 * Check that an encoded Mobile Ticket Bundle (in the Raw transport encoding, as the 'get (next) data' command returns it) conforms to MTS1 (version 1.7)
 * strictly: every requirement, also those which MTS1 only recommends (SHOULD), and nothing which MTS1 does not define. For tests, such as of what
 * {@linkplain MobileTicketBundleWriter} writes.
 * <p>
 * {@linkplain MobileTicketBundleParser} is permissive, as MTS1 (section 2.3) asks of decoding applications: it accepts other CBOR types where it can convert
 * them, and only insists on what keeps the signature meaningful, which is that the signed data is exactly what the issuer signed. This validator is the
 * opposite. A bundle which passes is parsed by the parser as it is.
 * <p>
 * The bundle must be:
 * <ul>
 * <li><b>CBOR:</b> one data item, and nothing after it, in the subset which MTS1 allows (section 2.3): byte strings for nested CBOR and the signature, and for
 * the rest maps with text string keys, arrays and text strings only. So no integers, floats, false, true, null, undefined or other simple values, and no tags.
 * Text strings are NFC normalised (SHOULD). The CBOR is decoded by the CBOR library of Peter O. (<code>com.upokecenter:cbor</code>), which also rejects CBOR
 * which is not well-formed or not valid (RFC 8949), such as a length which is longer than the data, invalid UTF-8, or a map with a key twice.</li>
 * <li><b>MTB Container</b> (section 2.6): a map of exactly <code>v</code> and <code>p</code>, which are byte strings. <code>v</code> is the text string
 * <code>1</code>.</li>
 * <li><b>Issuer Signed Ticket Bundle</b> (sections 2.3 and 2.4), in <code>p</code>: an array in the one-byte representation (SHOULD) of exactly three byte
 * strings: the Issuer Signature Protected Header, the Ticket Bundle and the signature. The byte strings have definite lengths in the shortest form, as the
 * parser reproduces the signed data from their content. A Device Signed Ticket Bundle (section 2.5) is not supported.</li>
 * <li><b>Issuer Signature Protected Header</b> (sections 2.4 and 5): a map with <code>alg</code> (ES256 or RS256), <code>iid</code> (a participant identifier,
 * possibly after <code>@</code>), <code>kid</code> (not empty) and <code>miv</code> (a positive integer, as a text string), and without <code>did</code>. If
 * present, <code>exp</code> and <code>nbf</code> are timestamps in the basic format of MTS8, <code>dsp</code> is a participant identifier, <code>dsi</code> is
 * there only with <code>dsp</code>, and <code>tpk</code> is a public JWK: <code>EC</code> with exactly <code>kty</code>, <code>crv</code> (P-256),
 * <code>x</code> and <code>y</code> (32 bytes each), or <code>RSA</code> with exactly <code>kty</code>, <code>n</code> and <code>e</code> (without leading zero
 * bytes), in base64url without padding (RFC 7518 section 6). Other parameters are allowed, as JSON.</li>
 * <li><b>Ticket Bundle</b> (section 2.3): a map from participant identifiers to arrays of one or more tickets, as JSON. The Ticket Bundle of an ID MTB is an
 * empty map.</li>
 * <li><b>Signature:</b> 64 bytes for ES256 (r and s, RFC 7518 section 3.4), 512 bytes for RS256 (a modulus of 4096 bits, MTS1 section 2.4).</li>
 * </ul>
 * Not checked:
 * <ul>
 * <li>How the other lengths are encoded: indefinite lengths, and lengths which are not in the shortest form, are accepted in the container, the header, the
 * Ticket Bundle and the major version, as MTS1 allows them. The cards of participant 36 use indefinite length maps.</li>
 * <li>The order of the keys in maps, which MTS1 does not define.</li>
 * <li>The signature, which is not verified, and the keys beyond their encoding (such as whether the point of an EC key is on the curve).</li>
 * <li>The <code>kid</code> against the thumbprint of the <code>tpk</code>, which MTS1 section 2.4 describes, as cards use the <code>kid</code> for the key of
 * the issuer.</li>
 * <li>Whether <code>exp</code> and <code>nbf</code> have passed: only their format is checked.</li>
 * <li>The tickets, beyond being JSON.</li>
 * </ul>
 */

public class MobileTicketBundleValidator {

	private static final String JSON_AS_TEXT = ", as all JSON data types are encoded as text strings (MTS1 section 2.3)";

	// a key which is in the data twice is rejected, and the order of the keys is kept for the messages
	private static final CBOREncodeOptions DECODE_OPTIONS = new CBOREncodeOptions("allowduplicatekeys=false;keepkeyorder=true");

	private static final Pattern BASE64URL = Pattern.compile("^[A-Za-z0-9_-]+$");

	private static final String ES256 = "ES256";
	private static final String RS256 = "RS256";

	// RFC 7518 section 3.4: r and s of 32 bytes each
	private static final int ES256_SIGNATURE_LENGTH = 64;
	// MTS1 section 2.4: RSASSA-PKCS1-v1_5 with a modulus of 4096 bits
	private static final int RS256_SIGNATURE_LENGTH = 512;
	// RFC 7518 section 6.2.1.2: the full size of a coordinate of P-256
	private static final int P256_COORDINATE_LENGTH = 32;

	// the one-byte representation (MTS1 section 2.3) of an array of three elements
	private static final int ARRAY_OF_THREE = 0x83;

	private static final Set<String> CONTAINER_PARAMETERS = set("v", "p");
	private static final Set<String> EC_PARAMETERS = set("kty", "crv", "x", "y");
	private static final Set<String> RSA_PARAMETERS = set("kty", "n", "e");

	private final MobileTicketBundleWriter writer = new MobileTicketBundleWriter();

	/**
	 * Check that the bundle conforms to MTS1 strictly.
	 *
	 * @param content the encoded Mobile Ticket Bundle (the MTB Container)
	 * @throws MobileTicketBundleValidationException if the bundle does not conform, with the first problem which was found
	 */

	public void validate(byte[] content) throws MobileTicketBundleValidationException {
		Map<String, Object> container = map(decode(content, "MTB Container"), "MTB Container");
		for (String parameter : CONTAINER_PARAMETERS) {
			if (!container.containsKey(parameter)) {
				throw new MobileTicketBundleValidationException("Expected " + parameter + " in the MTB Container (MTS1 section 2.6)");
			}
		}
		requireOnly(container, CONTAINER_PARAMETERS, "MTB Container",
				"MTS1 section 2.6 has no other parameters in version " + MobileTicketBundle.MAJOR_VERSION);

		byte[] v = byteString(container.get("v"), "major version (v)");
		String majorVersion = text(decode(v, "major version (v)"), "major version (v)");
		if (!MobileTicketBundle.MAJOR_VERSION.equals(majorVersion)) {
			throw new MobileTicketBundleValidationException(
					"Expected major version (v) " + MobileTicketBundle.MAJOR_VERSION + ", not " + quote(majorVersion) + " (MTS1 section 2.6)");
		}

		validateIssuerSignedTicketBundle(byteString(container.get("p"), "MTB Container payload (p)"));
	}

	private void validateIssuerSignedTicketBundle(byte[] p) throws MobileTicketBundleValidationException {
		if (p.length > 0 && (p[0] & 0xFF) != ARRAY_OF_THREE) {
			int initial = p[0] & 0xFF;
			if ((initial & 0xE0) != 0x80) {
				throw new MobileTicketBundleValidationException("Expected an array as the Issuer Signed Ticket Bundle (MTS1 section 2.4)");
			}
			if ((initial & 0x1F) < 24) {
				throw new MobileTicketBundleValidationException("Expected three elements in the Issuer Signed Ticket Bundle, not " + (initial & 0x1F)
						+ ": the Issuer Signature Protected Header, the Ticket Bundle and the signature (MTS1 section 2.4)");
			}
			throw new MobileTicketBundleValidationException(
					"Expected the one-byte representation of the array of the Issuer Signed Ticket Bundle, 83 (MTS1 section 2.3)");
		}
		List<Object> elements = list(decode(p, "Issuer Signed Ticket Bundle"), "Issuer Signed Ticket Bundle");
		byte[] encodedHeader = byteString(elements.get(0), "first element of the Issuer Signed Ticket Bundle");
		byte[] encodedTicketBundle = byteString(elements.get(1), "second element of the Issuer Signed Ticket Bundle");
		byte[] signature = byteString(elements.get(2), "signature");

		// the parser reproduces the signed data from the content of the byte strings
		byte[] reproduced = writer.writeArray(new byte[][] { encodedHeader, encodedTicketBundle, signature }, CborArrayLengthEncoding.ONE_BYTE);
		if (!Arrays.equals(reproduced, p)) {
			throw new MobileTicketBundleValidationException("Expected the elements of the Issuer Signed Ticket Bundle to be byte strings of definite length "
					+ "in the shortest form, as the data which the issuer signed is reproduced from their content");
		}

		Map<String, Object> header = map(decode(encodedHeader, "Issuer Signature Protected Header"), "Issuer Signature Protected Header");
		if (header.containsKey("did") && !header.containsKey("iid")) {
			throw new MobileTicketBundleValidationException("Device Signed Ticket Bundles (MTS1 section 2.5) are not supported");
		}
		String alg = validateIssuerSignatureProtectedHeader(header);

		validateTicketBundle(decode(encodedTicketBundle, "Ticket Bundle"));

		validateSignature(signature, alg);
	}

	/**
	 * @param header the decoded Issuer Signature Protected Header
	 * @return the signature algorithm
	 * @throws MobileTicketBundleValidationException if the header does not conform
	 */

	private String validateIssuerSignatureProtectedHeader(Map<String, Object> header) throws MobileTicketBundleValidationException {
		// MTS1 section 2.4: to tell it from the Device Signature Protected Header
		if (header.containsKey("did")) {
			throw new MobileTicketBundleValidationException("The Issuer Signature Protected Header must not contain did (MTS1 section 2.4)");
		}

		String alg = requiredText(header, "alg");
		if (!ES256.equals(alg) && !RS256.equals(alg)) {
			throw new MobileTicketBundleValidationException("Expected alg " + ES256 + " or " + RS256 + ", not " + quote(alg) + " (MTS1 section 2.4)");
		}
		requirePattern(requiredText(header, "iid"), "iid", MobileTicketBundleWriter.ISSUER_IDENTIFIER);
		if (requiredText(header, "kid").isEmpty()) {
			throw new MobileTicketBundleValidationException("Expected kid not to be empty, as it selects the key of the issuer (MTS1 section 2.4)");
		}
		// MTS1 section 5: miv, dsp and participant identifiers are positive integers encoded as text strings
		requirePattern(requiredText(header, "miv"), "miv", MobileTicketBundleWriter.POSITIVE_INTEGER);

		for (String timestamp : new String[] { "exp", "nbf" }) {
			String value = optionalText(header, timestamp);
			if (value != null) {
				try {
					Mts8Timestamp.parse(value);
				} catch (IllegalArgumentException e) {
					throw new MobileTicketBundleValidationException("Expected " + timestamp
							+ " to be a timestamp in the basic format of MTS8, such as 20301231T235959Z, not " + quote(value) + " (MTS1 section 2.4)", e);
				}
			}
		}

		String dsp = optionalText(header, "dsp");
		if (dsp != null) {
			requirePattern(dsp, "dsp", MobileTicketBundleWriter.POSITIVE_INTEGER);
		}
		if (optionalText(header, "dsi") != null && dsp == null) {
			throw new MobileTicketBundleValidationException("Expected dsp, as dsi is set (MTS1 section 2.4)");
		}

		if (header.containsKey("tpk")) {
			validateTokenPublicKey(map(header.get("tpk"), "Token Public Key (tpk)"));
		}

		// MTS1 section 5: other parameters are allowed, as JSON
		for (Map.Entry<String, Object> entry : header.entrySet()) {
			if (!"tpk".equals(entry.getKey())) {
				requireJson(entry.getValue(), "Issuer Signature Protected Header parameter " + quote(entry.getKey()));
			}
		}
		return alg;
	}

	private void validateTokenPublicKey(Map<String, Object> tpk) throws MobileTicketBundleValidationException {
		String kty = requiredText(tpk, "kty", "Token Public Key (tpk)");
		if ("EC".equals(kty)) {
			requireOnly(tpk, EC_PARAMETERS, "Token Public Key (tpk)", "MTS1 section 5 allows no other parameters");
			String crv = requiredText(tpk, "crv", "Token Public Key (tpk)");
			if (!"P-256".equals(crv)) {
				throw new MobileTicketBundleValidationException("Expected crv P-256 in the Token Public Key (tpk), not " + quote(crv) + " (MTS1 section 5)");
			}
			for (String coordinate : new String[] { "x", "y" }) {
				byte[] value = base64Url(requiredText(tpk, coordinate, "Token Public Key (tpk)"), coordinate);
				if (value.length != P256_COORDINATE_LENGTH) {
					throw new MobileTicketBundleValidationException("Expected " + coordinate + " of " + P256_COORDINATE_LENGTH
							+ " bytes in the Token Public Key (tpk), not " + value.length + " (RFC 7518 section 6.2.1)");
				}
			}
		} else if ("RSA".equals(kty)) {
			requireOnly(tpk, RSA_PARAMETERS, "Token Public Key (tpk)", "MTS1 section 5 allows no other parameters");
			for (String parameter : new String[] { "n", "e" }) {
				byte[] value = base64Url(requiredText(tpk, parameter, "Token Public Key (tpk)"), parameter);
				if (value[0] == 0) {
					throw new MobileTicketBundleValidationException(
							"Expected " + parameter + " without leading zero bytes in the Token Public Key (tpk) (RFC 7518 sections 2 and 6.3.1)");
				}
			}
		} else {
			throw new MobileTicketBundleValidationException("Expected kty EC or RSA in the Token Public Key (tpk), not " + quote(kty) + " (MTS1 section 5)");
		}
	}

	private void validateTicketBundle(Object ticketBundle) throws MobileTicketBundleValidationException {
		Map<String, Object> participants = map(ticketBundle, "Ticket Bundle");
		for (Map.Entry<String, Object> participant : participants.entrySet()) {
			String pid = participant.getKey();
			if (!MobileTicketBundleWriter.POSITIVE_INTEGER.matcher(pid).matches()) {
				throw new MobileTicketBundleValidationException(
						"Expected participant identifiers as the keys of the Ticket Bundle, not " + quote(pid) + " (MTS1 section 2.3)");
			}
			List<Object> tickets = list(participant.getValue(), "tickets of participant " + pid);
			if (tickets.isEmpty()) {
				throw new MobileTicketBundleValidationException(
						"Expected one or more tickets for participant " + pid + " in the Ticket Bundle (MTS1 section 2.7)");
			}
			requireJson(tickets, "tickets of participant " + pid);
		}
	}

	private void validateSignature(byte[] signature, String alg) throws MobileTicketBundleValidationException {
		int expected = ES256.equals(alg) ? ES256_SIGNATURE_LENGTH : RS256_SIGNATURE_LENGTH;
		if (signature.length != expected) {
			throw new MobileTicketBundleValidationException("Expected a signature of " + expected + " bytes for " + alg + ", not " + signature.length);
		}
	}

	/**
	 * Decode the single CBOR data item which the data consists of, in the subset of CBOR which MTS1 (section 2.3) allows.
	 *
	 * @param data        the CBOR encoded data item
	 * @param description what the data item is, for the messages
	 * @return the decoded data item: byte[], {@linkplain String}, {@linkplain List} or {@linkplain Map} (with {@linkplain String} keys, in the order of the
	 *         encoding)
	 * @throws MobileTicketBundleValidationException if the data is not a single data item of the subset
	 */

	private static Object decode(byte[] data, String description) throws MobileTicketBundleValidationException {
		if (data == null || data.length == 0) {
			throw new MobileTicketBundleValidationException("Expected " + description + ", not nothing");
		}
		CBORObject item;
		try {
			// also rejects data after the data item
			item = CBORObject.DecodeFromBytes(data, DECODE_OPTIONS);
		} catch (CBORException e) {
			throw new MobileTicketBundleValidationException("Malformed CBOR in the " + description + ": " + e.getMessage(), e);
		}
		return convert(item, description);
	}

	private static Object convert(CBORObject item, String description) throws MobileTicketBundleValidationException {
		if (item.isTagged()) {
			throw new MobileTicketBundleValidationException("Unexpected tag in the " + description + ", as MTS1 (section 2.3) has none");
		}
		switch (item.getType()) {
		case ByteString:
			return item.GetByteString();
		case TextString:
			String text = item.AsString();
			if (!Normalizer.isNormalized(text, Normalizer.Form.NFC)) {
				throw new MobileTicketBundleValidationException(
						"Text string " + quote(text) + " which is not NFC normalised in the " + description + " (MTS1 section 2.3)");
			}
			return text;
		case Array:
			List<Object> elements = new ArrayList<>();
			for (CBORObject element : item.getValues()) {
				elements.add(convert(element, description));
			}
			return elements;
		case Map:
			Map<String, Object> entries = new LinkedHashMap<>();
			for (Map.Entry<CBORObject, CBORObject> entry : item.getEntries()) {
				if (entry.getKey().getType() != CBORType.TextString) {
					throw new MobileTicketBundleValidationException(
							"Expected a text string as key in the " + description + ", as all object keys are encoded as text strings (MTS1 section 2.3)");
				}
				entries.put((String) convert(entry.getKey(), description), convert(entry.getValue(), description));
			}
			return entries;
		default:
			throw new MobileTicketBundleValidationException("Unexpected " + describe(item) + " in the " + description + JSON_AS_TEXT);
		}
	}

	private static String describe(CBORObject item) {
		if (item.isTrue()) {
			return "true";
		}
		if (item.isFalse()) {
			return "false";
		}
		if (item.isNull()) {
			return "null";
		}
		if (item.isUndefined()) {
			return "undefined";
		}
		switch (item.getType()) {
		case Integer:
			return "integer";
		case FloatingPoint:
			return "float";
		default:
			return "simple value";
		}
	}

	private static String quote(String text) {
		return "'" + text + "'";
	}

	/**
	 * Check that the value is JSON, as MTS1 section 2.3 encodes it: maps, arrays and text strings, but no byte strings, which are only for nested CBOR and
	 * signatures.
	 */

	private static void requireJson(Object value, String description) throws MobileTicketBundleValidationException {
		if (value instanceof String) {
			return;
		}
		if (value instanceof Map) {
			for (Object child : ((Map<?, ?>) value).values()) {
				requireJson(child, description);
			}
			return;
		}
		if (value instanceof List) {
			for (Object child : (List<?>) value) {
				requireJson(child, description);
			}
			return;
		}
		throw new MobileTicketBundleValidationException("Unexpected byte string in the " + description
				+ ", as JSON data types are encoded as text strings, and byte strings are for nested CBOR and signatures (MTS1 section 2.3)");
	}

	private static byte[] base64Url(String value, String name) throws MobileTicketBundleValidationException {
		// RFC 7515 section 2: without padding, line breaks or other characters, and the decoded value encodes back to the same text
		if (!BASE64URL.matcher(value).matches()) {
			throw new MobileTicketBundleValidationException(
					"Expected " + name + " in base64url without padding in the Token Public Key (tpk) (RFC 7515 section 2)");
		}
		byte[] decoded;
		try {
			decoded = Base64.getUrlDecoder().decode(value);
		} catch (IllegalArgumentException e) {
			throw new MobileTicketBundleValidationException("Expected " + name + " in base64url in the Token Public Key (tpk) (RFC 7515 section 2)", e);
		}
		if (decoded.length == 0 || !Base64.getUrlEncoder().withoutPadding().encodeToString(decoded).equals(value)) {
			throw new MobileTicketBundleValidationException("Expected " + name + " in canonical base64url in the Token Public Key (tpk) (RFC 7515 section 2)");
		}
		return decoded;
	}

	private static void requireOnly(Map<String, Object> map, Set<String> allowed, String description, String reason)
			throws MobileTicketBundleValidationException {
		for (String key : map.keySet()) {
			if (!allowed.contains(key)) {
				throw new MobileTicketBundleValidationException("Unexpected parameter " + quote(key) + " in the " + description + ": " + reason);
			}
		}
	}

	private static void requirePattern(String value, String name, Pattern pattern) throws MobileTicketBundleValidationException {
		if (!pattern.matcher(value).matches()) {
			throw new MobileTicketBundleValidationException(
					"Unexpected " + name + " " + quote(value) + " in the Issuer Signature Protected Header (MTS1 section 5)");
		}
	}

	private static String requiredText(Map<String, Object> map, String name) throws MobileTicketBundleValidationException {
		return requiredText(map, name, "Issuer Signature Protected Header");
	}

	private static String requiredText(Map<String, Object> map, String name, String description) throws MobileTicketBundleValidationException {
		if (!map.containsKey(name)) {
			throw new MobileTicketBundleValidationException("Expected " + name + " in the " + description + " (MTS1 sections 2.4 and 5)");
		}
		return text(map.get(name), name + " in the " + description);
	}

	private static String optionalText(Map<String, Object> map, String name) throws MobileTicketBundleValidationException {
		if (!map.containsKey(name)) {
			return null;
		}
		return text(map.get(name), name + " in the Issuer Signature Protected Header");
	}

	private static String text(Object value, String description) throws MobileTicketBundleValidationException {
		if (!(value instanceof String)) {
			throw new MobileTicketBundleValidationException("Expected " + description + " to be a text string, not " + type(value) + " (MTS1 section 2.3)");
		}
		return (String) value;
	}

	private static byte[] byteString(Object value, String description) throws MobileTicketBundleValidationException {
		if (!(value instanceof byte[])) {
			throw new MobileTicketBundleValidationException("Expected " + description + " to be a byte string, not " + type(value) + " (MTS1 section 2.3)");
		}
		return (byte[]) value;
	}

	@SuppressWarnings("unchecked")
	private static Map<String, Object> map(Object value, String description) throws MobileTicketBundleValidationException {
		if (!(value instanceof Map)) {
			throw new MobileTicketBundleValidationException("Expected " + description + " to be a map, not " + type(value));
		}
		return (Map<String, Object>) value;
	}

	@SuppressWarnings("unchecked")
	private static List<Object> list(Object value, String description) throws MobileTicketBundleValidationException {
		if (!(value instanceof List)) {
			throw new MobileTicketBundleValidationException("Expected " + description + " to be an array, not " + type(value) + " (MTS1 section 2.3)");
		}
		return (List<Object>) value;
	}

	private static String type(Object value) {
		if (value instanceof byte[]) {
			return "a byte string";
		}
		if (value instanceof String) {
			return "a text string";
		}
		if (value instanceof List) {
			return "an array";
		}
		return "a map";
	}

	private static Set<String> set(String... values) {
		return Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(values)));
	}

}
