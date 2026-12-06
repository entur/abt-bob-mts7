package no.entur.abt.bob.mts7.mtb;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

public class MobileTicketBundleValidatorTest {

	// genuine card, issuer 10 (without the status words), as in MobileTicketBundleWriterTest
	private static final String CARD = "A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C4603";

	// MTS7 sample of Hallandstrafiken (issuer 22), from https://github.com/bobcat-ticketing/bob-mtb-samples (test keys only)
	private static final String HLT = "a26176426131617058fa8358b3a663696964623232636b69646d6d7473372d3230313930393233636e6266703230323030313033"
			+ "543134333735385a6374706ba4636b74796245436363727665502d3235366178782b7575436e3175666b6c6c71417a4b32563733"
			+ "78535a4a337a5866707a645769585254467947336571307a4d6179782b64685f79526135615a586e634f5f3464536d544a336232"
			+ "4b6d4b70416269784b64706c485f4d6748776a4563616c67654553323536636d6976613641a05840328901596a33883760377781"
			+ "a882487bef29cc3c7cc7a308489dce6d4e6feb63da6948959ba447e092959d21c97038d8a6a8a431ef44663f7e8e8e84532cb267";

	// genuine card, issuer 36 (from the recording in the reader module): indefinite length arrays and maps
	private static final String CARD_36 = "A26176426131617058DE9F5895BF63616C6765455332353663696964623336636B6964626832636D697661366374706BBF636B74796245436363727665502D3235366178782B464F396F69475A57574B5537316478375857674358384C616246545533522D4A52337856445A76347762776179782B41535951454D626E6B68417A37597548426A5142624355612D6D4E336F423634617374356F416F63724949FFFF42BFFF5840DBF4C5A86B567A6DD8F804E2BDB157EBC13455D73A052F6925DABA0F037229DD011CF666B0B44A30296EF5003F9D98CB5AC9B0C0F3B495E8393B18D3D9D4EB82FF";

	private final MobileTicketBundleValidator validator = new MobileTicketBundleValidator();
	private final MobileTicketBundleParser parser = new MobileTicketBundleParser();
	private final MobileTicketBundleWriter writer = new MobileTicketBundleWriter();

	// valid bundles

	@Test
	public void testAcceptsSamples() throws Exception {
		for (String sample : new String[] { CARD, HLT }) {
			assertValid(Hex.decode(sample));
		}
	}

	@Test
	public void testAcceptsBundles() throws Exception {
		assertValid(bundle(header(), map(), signature(64)));

		// all optional parameters, and an issuer identifier for keys in the DNS
		Map<Object, Object> header = header();
		header.put("iid", "@71");
		header.put("exp", "20301231T235959.5+0100");
		header.put("dsp", "1");
		header.put("dsi", "device");
		assertValid(bundle(header, map(), signature(64)));

		// without a tpk, and with RS256
		Map<Object, Object> rsa = header();
		rsa.remove("tpk");
		rsa.put("alg", "RS256");
		assertValid(bundle(rsa, map(), signature(512)));

		// an RSA tpk
		Map<Object, Object> rsaTpk = header();
		rsaTpk.put("tpk", rsaKey());
		assertValid(bundle(rsaTpk, map(), signature(64)));
	}

	@Test
	public void testAcceptsOtherHeaderParametersAsJson() throws Exception {
		// MTS1 section 5: the header allows additional properties
		Map<Object, Object> header = header();
		header.put("xyz", "text");
		header.put("list", list("a", map("b", "c")));
		header.put("", map());
		assertValid(bundle(header, map(), signature(64)));
	}

	@Test
	public void testAcceptsTickets() throws Exception {
		assertValid(bundle(header(), map("71", list(map("a", "1", "b", list("2", "3")), "4"), "22", list(map())), signature(64)));
	}

	@Test
	public void testAcceptsWhatTheWriterWrites() throws Exception {
		IssuerSignatureProtectedHeader header = new IssuerSignatureProtectedHeader();
		header.setAlg("ES256");
		header.setIid("71");
		header.setKid("71:1");
		header.setMiv("6");
		header.setNbf("20230616T110236Z");
		header.setExp("20330616T110236Z");
		header.setDsp("71");
		header.setDsi("d");
		TokenPublicKey tpk = new TokenPublicKey();
		tpk.setKty("EC");
		tpk.setCrv("P-256");
		tpk.setX(base64Url(bytes(32, 1)));
		tpk.setY(base64Url(bytes(32, 2)));
		header.setTpk(tpk);

		byte[][] signedElements = { writer.writeIssuerSignatureProtectedHeader(header), MobileTicketBundleWriter.emptyTicketBundle() };
		assertValid(writer.write(new MobileTicketBundle(signedElements, signature(64), header)));
	}

	@Test
	public void testRejectsCardWithIndefiniteLengthArray() throws Exception {
		byte[] card = Hex.decode(CARD_36);
		// which the parser accepts
		// MTS1 section 2.3 recommends the one-byte representation of the array
		assertInvalid(card, "Expected the one-byte representation of the array of the Issuer Signed Ticket Bundle");

		// the maps have indefinite lengths too, which MTS1 allows
		MobileTicketBundle bundle = parser.parse(card);
		byte[][] elements = bundle.getSignedElements();
		assertValid(container(cbor("1"), cbor(list(elements[0], elements[1], bundle.getSignature()))));
	}

	// CBOR

	@Test
	public void testRejectsNothing() {
		assertInvalid(null, "Expected MTB Container, not nothing");
		assertInvalid(new byte[0], "Expected MTB Container, not nothing");
	}

	@Test
	public void testRejectsDataAfterEachPart() throws Exception {
		assertInvalid(concat(Hex.decode(CARD), new byte[] { 0 }), "Unexpected data after the MTB Container");
		assertInvalid(container(Hex.decode("613100"), validP()), "Unexpected data after the major version (v)");
		assertInvalid(container(cbor("1"), concat(validP(), new byte[] { 0 })), "Unexpected data after the Issuer Signed Ticket Bundle");
		assertInvalid(bundle(raw(Hex.toString(concat(cbor(header()), new byte[] { 0 }))), map(), signature(64)),
				"Unexpected data after the Issuer Signature Protected Header");
		assertInvalid(bundle(header(), raw("A000"), signature(64)), "Unexpected data after the Ticket Bundle");
	}

	@Test
	public void testRejectsEveryPrefix() {
		// truncated anywhere
		for (String sample : new String[] { CARD, HLT }) {
			byte[] bytes = Hex.decode(sample);
			for (int length = 0; length < bytes.length; length++) {
				byte[] prefix = Arrays.copyOf(bytes, length);
				assertThrows(MobileTicketBundleValidationException.class, () -> validator.validate(prefix), Integer.toString(length));
			}
		}
	}

	@Test
	public void testRejectsOtherTypes() throws Exception {
		// integers, floats and simple values, in the header
		for (String value : new String[] { "06", "20", "1903E8", "F93C00", "FA3F800000", "FB3FF0000000000000", "F4", "F5", "F6", "F7", "F0", "F820" }) {
			Map<Object, Object> header = header();
			header.put("xyz", raw(value));
			assertInvalid(bundle(header, map(), signature(64)), "Unexpected ");
		}
		// integer keys and byte string keys
		assertInvalid(raw("A201026170").bytes, "Expected a text string as key");
		assertInvalid(container(cbor("1"), validP(), raw("4178"), "x"), "Expected a text string as key");
	}

	@Test
	public void testRejectsTags() throws Exception {
		byte[] card = Hex.decode(CARD);
		// self-describe CBOR and encoded CBOR data item on the container
		assertInvalid(concat(Hex.decode("D9D9F7"), card), "Unexpected tag");
		assertInvalid(concat(Hex.decode("D818"), card), "Unexpected tag");
		// on v, p, the array, an element, the header and a value in it
		assertInvalid(container(raw("D818" + Hex.toString(cbor(cbor("1")))), validP()), "Unexpected tag");
		assertInvalid(container(cbor("1"), raw("D818" + Hex.toString(cbor(validP())))), "Unexpected tag");
		assertInvalid(container(cbor("1"), concat(Hex.decode("D818"), validP())), "Expected an array as the Issuer Signed Ticket Bundle");
		Map<Object, Object> miv = header();
		miv.put("miv", raw("C24106"));
		assertInvalid(bundle(miv, map(), signature(64)), "Unexpected tag");
		assertInvalid(bundle(raw("D818" + Hex.toString(cbor(header()))), map(), signature(64)), "Unexpected tag");
	}

	@Test
	public void testAcceptsIndefiniteLengths() throws Exception {
		// MTS1 allows them, and the validator does not check the encoding of lengths
		// as Jackson writes a map
		Map<String, Object> container = new LinkedHashMap<>();
		container.put("v", cbor("1"));
		container.put("p", validP());
		assertValid(new CBORMapper().writeValueAsBytes(container));

		Map<Object, Object> header = header();
		header.put("xyz", raw("7F6161FF"));
		assertValid(bundle(header, map(), signature(64)));
		assertValid(bundle(header(), raw("BFFF"), signature(64)));
		assertValid(container(Hex.decode("7F6131FF"), validP()));
	}

	@Test
	public void testAcceptsLengthsWhichAreNotInTheShortestForm() throws Exception {
		// MTS1 allows them, and the validator does not check the encoding of lengths
		Map<Object, Object> header = header();
		header.put("xyz", raw("780161"));
		assertValid(bundle(header, map(), signature(64)));
		header.put("xyz", raw("79000161"));
		assertValid(bundle(header, map(), signature(64)));
		assertValid(bundle(header(), raw("B800"), signature(64)));
	}

	@Test
	public void testRejectsElementsWhichAreNotInTheShortestForm() throws Exception {
		// as the parser could not reproduce the data which the issuer signed
		String message = "Expected the elements of the Issuer Signed Ticket Bundle to be byte strings of definite length in the shortest form";
		assertInvalid(container(cbor("1"), concat(Hex.decode("83"), cbor(cbor(header())), Hex.decode("5801A0"), cbor(signature(64)))), message);
		assertInvalid(container(cbor("1"), concat(Hex.decode("83"), cbor(cbor(header())), Hex.decode("5F41A0FF"), cbor(signature(64)))), message);
		byte[] encodedHeader = cbor(header());
		assertInvalid(container(cbor("1"),
				concat(Hex.decode("83"), Hex.decode(String.format("5900%02X", encodedHeader.length)), encodedHeader, cbor(cbor(map())), cbor(signature(64)))),
				message);
	}

	@Test
	public void testRejectsLengthsLongerThanTheData() throws Exception {
		Map<Object, Object> header = header();
		for (String value : new String[] { "45", "5B7FFFFFFFFFFFFFFF", "5BFFFFFFFFFFFFFFFF", "9AFFFFFFFF", "BAFFFFFFFF", "7A00010000" }) {
			header.put("xyz", raw(value));
			assertInvalid(bundle(header, map(), signature(64)), "", value);
		}
		// lengths of 2^32 - 1 and 2^64 - 1 followed by what would be the chunks of an indefinite length string
		assertInvalid(container(Hex.decode("7AFFFFFFFF6131FF"), validP()), "Length of text string is longer than the data in the major version (v)");
		assertInvalid(container(Hex.decode("7BFFFFFFFFFFFFFFFF6131FF"), validP()), "Length of text string is longer than the data in the major version (v)");
		header.put("xyz", raw("5AFFFFFFFF4131FF"));
		assertInvalid(bundle(header, map(), signature(64)), "Length of byte string is longer than the data");
	}

	@Test
	public void testAcceptsIndefiniteLengthStrings() throws Exception {
		Map<Object, Object> header = header();
		header.put("xyz", raw("7F616161626063C3A963FF"));
		assertValid(bundle(header, map(), signature(64)));
		// the major version in two chunks, and no chunks
		assertValid(container(raw("5F41614131FF"), validP()));
		header.put("xyz", raw("7FFF"));
		assertValid(bundle(header, map(), signature(64)));
	}

	@Test
	public void testRejectsMalformedIndefiniteLengthStrings() throws Exception {
		Map<Object, Object> header = header();
		// RFC 8949 section 3.2.3: each chunk of a text string is valid UTF-8, so é (C3 A9) can not be split, in a value or in a key
		header.put("xyz", raw("7F61C361A9FF"));
		assertInvalid(bundle(header, map(), signature(64)), "Invalid UTF-8 in a chunk of a text string");
		assertInvalid(bundle(header(), map(raw("7F61C361A9FF"), list("1")), signature(64)), "Invalid UTF-8 in a chunk of a text string");
		// chunks which are not definite length strings of the same type
		for (String value : new String[] { "7F4161FF", "7F7F6161FFFF", "7FC06161FF", "7F01FF" }) {
			header.put("xyz", raw(value));
			assertInvalid(bundle(header, map(), signature(64)), "Expected a definite length text string as chunk", value);
		}
		assertInvalid(container(raw("5F6131FF"), validP()), "Expected a definite length byte string as chunk");
		// without the break
		assertInvalid(container(Hex.decode("7F6131"), validP()), "Unexpected end of the data in the major version (v)");
	}

	@Test
	public void testRejectsBreaksAndReservedAdditionalInformation() throws Exception {
		Map<Object, Object> header = header();
		header.put("xyz", raw("FF"));
		assertInvalid(bundle(header, map(), signature(64)), "Unexpected break");
		// a break in place of the value of an entry of an indefinite length map
		assertInvalid(bundle(header(), raw("BF6131FF"), signature(64)), "Unexpected break");
		for (String value : new String[] { "5C", "7D", "9E", "BC" }) {
			header.put("xyz", raw(value));
			assertInvalid(bundle(header, map(), signature(64)), "with additional information", value);
		}
	}

	@Test
	public void testRejectsDeepNesting() throws Exception {
		StringBuilder nested = new StringBuilder();
		for (int i = 0; i < 10_000; i++) {
			nested.append("81");
		}
		nested.append("A0");
		assertInvalid(bundle(header(), map("71", raw(nested.toString())), signature(64)), "nested deeper than");
	}

	@Test
	public void testRejectsTooManyDataItems() throws Exception {
		// a flat array of empty maps, one byte each, in place of the byte string p
		int count = StrictCborReader.MAX_ITEMS;
		byte[] emptyMaps = new byte[count];
		Arrays.fill(emptyMaps, (byte) 0xA0);
		assertInvalid(container(cbor("1"), new Raw(concat(Hex.decode("9A00010000"), emptyMaps))), "More than 65536 data items in the MTB Container");

		// up to the limit in the Ticket Bundle: the map, the participant identifier, the array and the tickets
		List<Object> tickets = new ArrayList<>(Collections.nCopies(count - 3, ""));
		assertValid(bundle(header(), map("71", tickets), signature(64)));
		tickets.add("");
		assertInvalid(bundle(header(), map("71", tickets), signature(64)), "More than 65536 data items in the Ticket Bundle");
	}

	@Test
	public void testRejectsDuplicateKeys() throws Exception {
		assertInvalid(container(cbor("1"), validP(), "p", validP()), "Duplicate key 'p'");
		// in the header and in the tpk
		assertInvalid(bundle(raw("A3" + "63696964623130" + "63696964623939" + "636B6964626B31"), map(), signature(64)), "Duplicate key 'iid'");
		Map<Object, Object> header = header();
		header.put("tpk", raw("A2636B7479624543636B7479624543"));
		assertInvalid(bundle(header, map(), signature(64)), "Duplicate key 'kty'");
	}

	@Test
	public void testRejectsTextWhichIsNotUtf8OrNotNfcNormalised() throws Exception {
		Map<Object, Object> header = header();
		header.put("xyz", raw("62C328"));
		assertInvalid(bundle(header, map(), signature(64)), "Invalid UTF-8");
		// an overlong encoding, and an encoded surrogate
		header.put("xyz", raw("62C080"));
		assertInvalid(bundle(header, map(), signature(64)), "Invalid UTF-8");
		header.put("xyz", raw("63EDA080"));
		assertInvalid(bundle(header, map(), signature(64)), "Invalid UTF-8");
		// in a key, and a key which is not NFC normalised
		assertInvalid(bundle(header(), map(raw("62C328"), list("1")), signature(64)), "Invalid UTF-8");
		assertInvalid(bundle(header(), map("71", list(map("e\u0301", "1"))), signature(64)), "not NFC normalised");
		// e with a combining acute accent, which is é in NFC
		header.put("xyz", "é");
		assertInvalid(bundle(header, map(), signature(64)), "not NFC normalised");
		header.put("xyz", "é");
		assertValid(bundle(header, map(), signature(64)));
	}

	// MTB Container

	@Test
	public void testRejectsContainerWhichIsNotAMap() throws Exception {
		assertInvalid(cbor(list(cbor("1"), validP())), "Expected MTB Container to be a map");
		assertInvalid(cbor("x"), "Expected MTB Container to be a map");
	}

	@Test
	public void testRejectsContainerWithoutOrWithOtherParameters() throws Exception {
		assertInvalid(cbor(map("p", validP())), "Expected v in the MTB Container");
		assertInvalid(cbor(map("v", cbor("1"))), "Expected p in the MTB Container");
		assertInvalid(container(cbor("1"), validP(), "x", "y"), "Unexpected parameter 'x' in the MTB Container");
	}

	@Test
	public void testQuotesTextFromTheBundleInMessages() throws Exception {
		// as messages may be logged: a line break and a character which changes the direction of text are escaped, and a long text is shortened
		String key = "x\ny\u202E" + repeat('a', 96);
		assertInvalid(container(cbor("1"), validP(), key, "y"),
				"Unexpected parameter 'x\\u000Ay\\u202E" + repeat('a', 60) + "'... (100 characters) in the MTB Container");

		assertEquals("''", StrictCborReader.quote(""));
		assertEquals("'" + repeat('a', 64) + "'", StrictCborReader.quote(repeat('a', 64)));
		assertEquals("'" + repeat('a', 64) + "'... (65 characters)", StrictCborReader.quote(repeat('a', 65)));
		// not half of a character which takes two
		assertEquals("'" + repeat('a', 63) + "'... (65 characters)", StrictCborReader.quote(repeat('a', 63) + "\uD83D\uDE00"));
		assertEquals("'a\\u0000\\u2028\\u200Bb'", StrictCborReader.quote("a\u0000\u2028\u200Bb"));
		// a supplementary format character (the language tag, U+E0001) by both of its UTF-16 code units, but not other supplementary characters
		assertEquals("'a\\uDB40\\uDC01b'", StrictCborReader.quote("a\uDB40\uDC01b"));
		assertEquals("'\uD83D\uDE00'", StrictCborReader.quote("\uD83D\uDE00"));
	}

	@Test
	public void testShortensLongParticipantIdentifiersInMessages() throws Exception {
		String pid = repeat('1', 10_000);
		MobileTicketBundleValidationException e = assertThrows(MobileTicketBundleValidationException.class,
				() -> validator.validate(bundle(header(), map(pid, list(map("a", new byte[] { 1 }))), signature(64))));
		assertTrue(e.getMessage().contains("tickets of participant '" + repeat('1', 64) + "'... (10000 characters)"), e.getMessage());
		assertTrue(e.getMessage().length() < 400, e.getMessage());
	}

	@Test
	public void testDoesNotAttachCausesWithTextFromTheBundle() throws Exception {
		// the message of the cause would have the text as it is
		Map<Object, Object> header = header();
		header.put("exp", "x\n\u202E");
		MobileTicketBundleValidationException e = assertThrows(MobileTicketBundleValidationException.class,
				() -> validator.validate(bundle(header, map(), signature(64))));
		assertTrue(e.getMessage().contains("'x\\u000A\\u202E'"), e.getMessage());
		assertNull(e.getCause());
	}

	@Test
	public void testRejectsVAndPWhichAreNotByteStrings() throws Exception {
		// base64 text, which data binding to byte[] accepts, and arrays of integers
		assertInvalid(cbor(map("v", cbor("1"), "p", Base64.getEncoder().encodeToString(validP()))), "Expected MTB Container payload (p) to be a byte string");
		assertInvalid(cbor(map("v", "1", "p", validP())), "Expected major version (v) to be a byte string");
		assertInvalid(cbor(map("v", cbor("1"), "p", raw("8301020304"))), "Unexpected integer");
		assertInvalid(cbor(map("v", raw("F6"), "p", validP())), "Unexpected null");
	}

	@Test
	public void testRejectsOtherMajorVersions() throws Exception {
		assertInvalid(container(cbor("2"), validP()), "Expected major version (v) 1, not '2'");
		assertInvalid(container(raw("01"), validP()), "Unexpected integer");
		assertInvalid(container(cbor(new byte[] { '1' }), validP()), "Expected major version (v) to be a text string, not a byte string");
		assertInvalid(container(new byte[0], validP()), "Expected major version (v), not nothing");
	}

	// Issuer Signed Ticket Bundle

	@Test
	public void testRejectsOtherRepresentationsOfTheArray() throws Exception {
		assertInvalid(container(cbor("1"), cbor(map())), "Expected an array as the Issuer Signed Ticket Bundle");
		assertInvalid(container(cbor("1"), cbor(list(cbor(header()), signature(64)))), "Expected three elements in the Issuer Signed Ticket Bundle, not 2");
		assertInvalid(container(cbor("1"), cbor(list(cbor(header()), cbor(map()), cbor(map()), signature(64)))),
				"Expected three elements in the Issuer Signed Ticket Bundle, not 4");
		byte[] elements = Arrays.copyOfRange(validP(), 1, validP().length);
		// MTS1 section 2.3 recommends the one-byte representation
		assertInvalid(container(cbor("1"), concat(Hex.decode("9803"), elements)), "Expected the one-byte representation");
		assertInvalid(container(cbor("1"), concat(Hex.decode("9F"), elements, Hex.decode("FF"))), "Expected the one-byte representation");
	}

	@Test
	public void testRejectsElementsWhichAreNotByteStrings() throws Exception {
		byte[] header = cbor(cbor(header()));
		byte[] ticketBundle = cbor(cbor(map()));
		byte[] signature = cbor(signature(64));
		for (String element : new String[] { "F6", "F7", "F0", "6141", "A0" }) {
			assertInvalid(container(cbor("1"), concat(Hex.decode("83"), Hex.decode(element), ticketBundle, signature)), "", element);
			assertInvalid(container(cbor("1"), concat(Hex.decode("83"), header, Hex.decode(element), signature)), "", element);
			assertInvalid(container(cbor("1"), concat(Hex.decode("83"), header, ticketBundle, Hex.decode(element))), "", element);
		}
	}

	// Issuer Signature Protected Header

	@Test
	public void testRejectsHeaderWhichIsNotAMap() throws Exception {
		assertInvalid(bundle(list(), map(), signature(64)), "Expected Issuer Signature Protected Header to be a map, not an array");
		assertInvalid(bundle(raw("F6"), map(), signature(64)), "Unexpected null");
		assertInvalid(bundle(raw(""), map(), signature(64)), "Expected Issuer Signature Protected Header, not nothing");
	}

	@Test
	public void testRejectsHeaderWithoutRequiredParameters() throws Exception {
		for (String parameter : new String[] { "alg", "iid", "kid", "miv" }) {
			Map<Object, Object> header = header();
			header.remove(parameter);
			assertInvalid(bundle(header, map(), signature(64)), "Expected " + parameter + " in the Issuer Signature Protected Header");
		}
	}

	@Test
	public void testRejectsHeaderParametersWhichAreNotText() throws Exception {
		// a miv as an integer, as some cards have it, which the parser accepts
		for (String parameter : new String[] { "alg", "iid", "kid", "miv", "exp", "nbf", "dsp", "dsi" }) {
			Map<Object, Object> header = header();
			header.put(parameter, raw("06"));
			if ("dsi".equals(parameter)) {
				header.put("dsp", "1");
			}
			assertInvalid(bundle(header, map(), signature(64)), "Unexpected integer", parameter);
		}
		Map<Object, Object> header = header();
		header.put("kid", map());
		assertInvalid(bundle(header, map(), signature(64)), "Expected kid in the Issuer Signature Protected Header to be a text string, not a map");
	}

	@Test
	public void testRejectsOtherValuesOfHeaderParameters() throws Exception {
		assertInvalidHeader("alg", "HS256", "Expected alg ES256 or RS256");
		assertInvalidHeader("alg", "ES384", "Expected alg ES256 or RS256");
		for (String iid : new String[] { "", "0", "010", "-1", "1.5", "@", "@@1", "x" }) {
			assertInvalidHeader("iid", iid, "Unexpected iid");
		}
		assertInvalidHeader("kid", "", "Expected kid not to be empty");
		for (String miv : new String[] { "", "0", "06", "1.5", "x" }) {
			assertInvalidHeader("miv", miv, "Unexpected miv");
		}
		assertInvalidHeader("dsp", "x", "Unexpected dsp");
		// not in the basic format of MTS8
		for (String timestamp : new String[] { "2023-06-16T11:02:36Z", "20230616T110236", "20230616T1102Z", "20230230T110236Z", "20230616T240000Z", "" }) {
			assertInvalidHeader("exp", timestamp, "Expected exp to be a timestamp");
			assertInvalidHeader("nbf", timestamp, "Expected nbf to be a timestamp");
		}
	}

	@Test
	public void testRejectsDidAndDsiWithoutDsp() throws Exception {
		assertInvalidHeader("did", "device", "must not contain did");

		Map<Object, Object> device = map("alg", "HS256", "did", "device", "kid", "k");
		assertInvalid(bundle(device, map(), signature(64)), "Device Signed Ticket Bundles (MTS1 section 2.5) are not supported");

		assertInvalidHeader("dsi", "device", "Expected dsp, as dsi is set");
	}

	@Test
	public void testRejectsOtherHeaderParametersWhichAreNotJson() throws Exception {
		Map<Object, Object> header = header();
		header.put("xyz", list(new byte[] { 1 }));
		assertInvalid(bundle(header, map(), signature(64)), "Unexpected byte string in the Issuer Signature Protected Header parameter 'xyz'");
	}

	// Token Public Key

	@Test
	public void testRejectsTokenPublicKeyWhichIsNotAMap() throws Exception {
		assertInvalidHeader("tpk", "x", "Expected Token Public Key (tpk) to be a map, not a text string");
		assertInvalidHeader("tpk", raw("F6"), "Unexpected null");
	}

	@Test
	public void testRejectsTokenPublicKeyWithOtherParameters() throws Exception {
		// such as the private key
		Map<Object, Object> ec = ecKey();
		ec.put("d", base64Url(bytes(32, 3)));
		assertInvalidTokenPublicKey(ec, "Unexpected parameter 'd' in the Token Public Key (tpk)");

		Map<Object, Object> rsa = rsaKey();
		rsa.put("kid", "1");
		assertInvalidTokenPublicKey(rsa, "Unexpected parameter 'kid' in the Token Public Key (tpk)");

		Map<Object, Object> mixed = ecKey();
		mixed.put("n", base64Url(bytes(256, 1)));
		assertInvalidTokenPublicKey(mixed, "Unexpected parameter 'n' in the Token Public Key (tpk)");
	}

	@Test
	public void testRejectsTokenPublicKeyWithoutRequiredParameters() throws Exception {
		for (String parameter : new String[] { "kty", "crv", "x", "y" }) {
			Map<Object, Object> ec = ecKey();
			ec.remove(parameter);
			assertInvalidTokenPublicKey(ec, "Expected " + parameter + " in the Token Public Key (tpk)");
		}
		for (String parameter : new String[] { "n", "e" }) {
			Map<Object, Object> rsa = rsaKey();
			rsa.remove(parameter);
			assertInvalidTokenPublicKey(rsa, "Expected " + parameter + " in the Token Public Key (tpk)");
		}
	}

	@Test
	public void testRejectsOtherKeys() throws Exception {
		Map<Object, Object> okp = ecKey();
		okp.put("kty", "OKP");
		assertInvalidTokenPublicKey(okp, "Expected kty EC or RSA");

		Map<Object, Object> p384 = ecKey();
		p384.put("crv", "P-384");
		assertInvalidTokenPublicKey(p384, "Expected crv P-256");

		Map<Object, Object> shortX = ecKey();
		shortX.put("x", base64Url(bytes(31, 1)));
		assertInvalidTokenPublicKey(shortX, "Expected x of 32 bytes");

		// RFC 7518 section 6.2.1.2: the full size of the coordinate, so leading zeros are kept
		Map<Object, Object> longY = ecKey();
		longY.put("y", base64Url(concat(new byte[] { 0 }, bytes(32, 1))));
		assertInvalidTokenPublicKey(longY, "Expected y of 32 bytes");

		Map<Object, Object> leadingZero = rsaKey();
		leadingZero.put("n", base64Url(concat(new byte[] { 0 }, bytes(512, 1))));
		assertInvalidTokenPublicKey(leadingZero, "Expected n without leading zero bytes");
	}

	@Test
	public void testRejectsKeyParametersWhichAreNotBase64UrlWithoutPadding() throws Exception {
		String x = base64Url(bytes(32, 1));
		// padding, base64 instead of base64url, whitespace, nothing, and bits after the last byte (the last character of 43 encodes 4 bits)
		for (String value : new String[] { x + "=", x.replace('-', '+').substring(0, 42) + "+", " " + x, "",
				x.substring(0, 42) + nextBase64UrlCharacter(x.charAt(42)) }) {
			Map<Object, Object> ec = ecKey();
			ec.put("x", value);
			assertInvalidTokenPublicKey(ec, "base64url");
		}
	}

	// Ticket Bundle

	@Test
	public void testRejectsTicketBundleWhichIsNotAMapOfParticipants() throws Exception {
		assertInvalid(bundle(header(), list(), signature(64)), "Expected Ticket Bundle to be a map, not an array");
		assertInvalid(bundle(header(), map("x", list("1")), signature(64)), "Expected participant identifiers as the keys of the Ticket Bundle, not 'x'");
		assertInvalid(bundle(header(), map("071", list("1")), signature(64)), "Expected participant identifiers");
	}

	@Test
	public void testRejectsParticipantsWithoutTicketsInAnArray() throws Exception {
		assertInvalid(bundle(header(), map("71", map()), signature(64)), "Expected tickets of participant 71 to be an array, not a map");
		assertInvalid(bundle(header(), map("71", list()), signature(64)), "Expected one or more tickets for participant 71");
	}

	@Test
	public void testRejectsTicketsWhichAreNotJson() throws Exception {
		assertInvalid(bundle(header(), map("71", list(map("a", new byte[] { 1 }))), signature(64)), "Unexpected byte string in the tickets of participant 71");
		assertInvalid(bundle(header(), map("71", list(map("a", raw("01")))), signature(64)), "Unexpected integer");
		assertInvalid(bundle(header(), map("71", list(map("a", raw("F5")))), signature(64)), "Unexpected true");
	}

	// signature

	@Test
	public void testRejectsSignaturesOfOtherLengths() throws Exception {
		assertInvalid(bundle(header(), map(), signature(63)), "Expected a signature of 64 bytes for ES256, not 63");
		assertInvalid(bundle(header(), map(), signature(72)), "Expected a signature of 64 bytes for ES256, not 72");
		Map<Object, Object> rsa = header();
		rsa.put("alg", "RS256");
		assertInvalid(bundle(rsa, map(), signature(64)), "Expected a signature of 512 bytes for RS256, not 64");
		assertInvalid(bundle(header(), map(), new byte[0]), "Expected a signature of 64 bytes for ES256, not 0");
	}

	private void assertValid(byte[] content) throws Exception {
		assertDoesNotThrow(() -> validator.validate(content));
		// what is valid, the parser takes as it is
		MobileTicketBundle bundle = parser.parse(content);
		assertTrue(bundle.hasIssuerSignatureProtectedHeader());
	}

	private void assertInvalid(byte[] content, String message) {
		assertInvalid(content, message, null);
	}

	private void assertInvalid(byte[] content, String message, String what) {
		MobileTicketBundleValidationException e = assertThrows(MobileTicketBundleValidationException.class, () -> validator.validate(content), what);
		assertTrue(e.getMessage().contains(message), (what != null ? what + ": " : "") + e.getMessage());
	}

	private void assertInvalidHeader(String parameter, Object value, String message) throws Exception {
		Map<Object, Object> header = header();
		header.put(parameter, value);
		assertInvalid(bundle(header, map(), signature(64)), message, parameter + " " + value);
	}

	private void assertInvalidTokenPublicKey(Map<Object, Object> tpk, String message) throws Exception {
		Map<Object, Object> header = header();
		header.put("tpk", tpk);
		assertInvalid(bundle(header, map(), signature(64)), message, tpk.toString());
	}

	private static Map<Object, Object> header() {
		return map("alg", "ES256", "iid", "10", "kid", "10:20230213", "miv", "6", "nbf", "20230616T110236Z", "tpk", ecKey());
	}

	private static Map<Object, Object> ecKey() {
		return map("kty", "EC", "crv", "P-256", "x", base64Url(bytes(32, 1)), "y", base64Url(bytes(32, 2)));
	}

	private static Map<Object, Object> rsaKey() {
		return map("kty", "RSA", "n", base64Url(bytes(512, 1)), "e", "AQAB");
	}

	private static byte[] validP() {
		return cbor(list(cbor(header()), cbor(map()), signature(64)));
	}

	private static byte[] bundle(Object header, Object ticketBundle, byte[] signature) {
		return container(cbor("1"), cbor(list(cbor(header), cbor(ticketBundle), signature)));
	}

	private static byte[] container(Object v, Object p, Object... more) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		writeHead(out, 5, 2 + more.length / 2);
		write(out, "v");
		write(out, v);
		write(out, "p");
		write(out, p);
		for (Object item : more) {
			write(out, item);
		}
		return out.toByteArray();
	}

	private static byte[] signature(int length) {
		return bytes(length, 7);
	}

	private static byte[] bytes(int length, int seed) {
		byte[] bytes = new byte[length];
		for (int i = 0; i < length; i++) {
			bytes[i] = (byte) (seed + i + 1);
		}
		return bytes;
	}

	private static String base64Url(byte[] bytes) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private static char nextBase64UrlCharacter(char c) {
		String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
		return alphabet.charAt((alphabet.indexOf(c) + 1) % alphabet.length());
	}

	private static String repeat(char c, int count) {
		char[] chars = new char[count];
		Arrays.fill(chars, c);
		return new String(chars);
	}

	private static byte[] concat(byte[]... parts) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		for (byte[] part : parts) {
			out.write(part, 0, part.length);
		}
		return out.toByteArray();
	}

	private static Map<Object, Object> map(Object... keyValues) {
		Map<Object, Object> map = new LinkedHashMap<>();
		for (int i = 0; i < keyValues.length; i += 2) {
			map.put(keyValues[i], keyValues[i + 1]);
		}
		return map;
	}

	private static List<Object> list(Object... values) {
		return new ArrayList<>(Arrays.asList(values));
	}

	private static Raw raw(String hex) {
		return new Raw(Hex.decode(hex));
	}

	/**
	 * Encoded CBOR, written as it is.
	 */

	private static final class Raw {
		private final byte[] bytes;

		private Raw(byte[] bytes) {
			this.bytes = bytes;
		}

		@Override
		public String toString() {
			return Hex.toString(bytes);
		}
	}

	/**
	 * Encode with definite lengths in the shortest form, as the writer does, unless {@linkplain Raw}.
	 */

	private static byte[] cbor(Object value) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		write(out, value);
		return out.toByteArray();
	}

	private static void write(ByteArrayOutputStream out, Object value) {
		if (value instanceof Raw) {
			byte[] bytes = ((Raw) value).bytes;
			out.write(bytes, 0, bytes.length);
		} else if (value instanceof byte[]) {
			byte[] bytes = (byte[]) value;
			writeHead(out, 2, bytes.length);
			out.write(bytes, 0, bytes.length);
		} else if (value instanceof String) {
			byte[] bytes = ((String) value).getBytes(StandardCharsets.UTF_8);
			writeHead(out, 3, bytes.length);
			out.write(bytes, 0, bytes.length);
		} else if (value instanceof List) {
			List<?> list = (List<?>) value;
			writeHead(out, 4, list.size());
			for (Object element : list) {
				write(out, element);
			}
		} else if (value instanceof Map) {
			Map<?, ?> map = (Map<?, ?>) value;
			writeHead(out, 5, map.size());
			for (Map.Entry<?, ?> entry : map.entrySet()) {
				write(out, entry.getKey());
				write(out, entry.getValue());
			}
		} else {
			throw new IllegalArgumentException(String.valueOf(value));
		}
	}

	private static void writeHead(ByteArrayOutputStream out, int majorType, long length) {
		int type = majorType << 5;
		if (length < 24) {
			out.write(type | (int) length);
		} else if (length < 0x100) {
			out.write(type | 24);
			out.write((int) length);
		} else if (length < 0x10000) {
			out.write(type | 25);
			out.write((int) (length >> 8));
			out.write((int) length);
		} else {
			out.write(type | 26);
			for (int shift = 24; shift >= 0; shift -= 8) {
				out.write((int) (length >> shift));
			}
		}
	}

}
