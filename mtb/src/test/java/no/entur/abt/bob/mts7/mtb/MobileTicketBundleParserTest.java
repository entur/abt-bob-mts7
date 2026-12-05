package no.entur.abt.bob.mts7.mtb;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

public class MobileTicketBundleParserTest {

	private static final CBORMapper CBOR = new CBORMapper();

	// genuine card (without the status words)
	private static final String GET_NEXT_DATA = "A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C4603";

	private final MobileTicketBundleParser parser = new MobileTicketBundleParser(CBOR);

	@Test
	public void testNullIsNotAMobileTicketBundle() {
		// CBOR null, which the card can return as its MTB
		org.junit.jupiter.api.Assertions.assertThrows(java.io.IOException.class, () -> parser.parse(new byte[] { (byte) 0xF6 }));
	}

	@Test
	public void testParseCard() throws Exception {
		MobileTicketBundle bundle = parser.parse(Hex.decode(GET_NEXT_DATA));

		assertEquals("1", bundle.getMajorVersion());

		// header and (empty) ticket bundle
		assertEquals(2, bundle.getSignedElements().length);
		assertEquals(64, bundle.getSignature().length);

		IssuerSignatureProtectedHeader header = bundle.getIssuerSignatureProtectedHeader();
		assertNotNull(header);
		assertEquals("ES256", header.getAlg());
		assertEquals("10", header.getIid());
		assertEquals("10:20230213", header.getKid());
		assertEquals("6", header.getMiv());
		assertEquals("20230616T110236Z", header.getNbf());
		assertNull(header.getDid());

		TokenPublicKey tpk = header.getTpk();
		assertEquals("EC", tpk.getKty());
		assertEquals("P-256", tpk.getCrv());
		assertNotNull(tpk.getX());
		assertNotNull(tpk.getY());
		assertNull(tpk.getN());
		assertNull(tpk.getE());
	}

	@Test
	public void testSkipsDeviceSignatureProtectedHeader() throws Exception {
		Map<String, Object> device = header();
		device.put("did", "device");

		Map<String, Object> issuer = header();
		issuer.put("kid", "issuer");

		MobileTicketBundle bundle = parser.parse(encode(CBOR.writeValueAsBytes(device), CBOR.writeValueAsBytes(issuer), new byte[] { 1, 2, 3 }));

		assertEquals("issuer", bundle.getIssuerSignatureProtectedHeader().getKid());
		assertArrayEquals(new byte[] { 1, 2, 3 }, bundle.getSignature());
		assertNull(bundle.getMajorVersion());
	}

	@Test
	public void testNoIssuerSignatureProtectedHeader() throws Exception {
		Map<String, Object> withoutKid = header();
		withoutKid.remove("kid");

		MobileTicketBundle bundle = parser.parse(encode(CBOR.writeValueAsBytes(withoutKid), new byte[] { 1 }));

		assertFalse(bundle.hasIssuerSignatureProtectedHeader());
	}

	@Test
	public void testIgnoresUnknownFields() throws Exception {
		Map<String, Object> header = header();
		header.put("xyz", 1);
		@SuppressWarnings("unchecked")
		Map<String, Object> tpk = (Map<String, Object>) header.get("tpk");
		tpk.put("use", "sig");

		MobileTicketBundle bundle = parser.parse(encode(CBOR.writeValueAsBytes(header), new byte[] { 1 }));

		assertEquals("EC", bundle.getIssuerSignatureProtectedHeader().getTpk().getKty());
	}

	@Test
	public void testConvertsIntegerMinorVersionToText() throws Exception {
		// header() encodes miv as a CBOR integer
		MobileTicketBundle bundle = parser.parse(encode(CBOR.writeValueAsBytes(header()), new byte[] { 1 }));

		assertEquals("6", bundle.getIssuerSignatureProtectedHeader().getMiv());
	}

	@Test
	public void testRejectsMissingIssuerSignedTicketBundle() throws Exception {
		assertThrows(IOException.class, () -> parser.parse(CBOR.writeValueAsBytes(new LinkedHashMap<>())));
	}

	@Test
	public void testRejectsBundleWithoutSignedElements() throws Exception {
		assertThrows(IOException.class, () -> parser.parse(encode(new byte[] { 1 })));
	}

	@Test
	public void testRejectsNullElement() throws Exception {
		// CBOR null instead of a byte string, as a signed element or as the signature
		byte[] header = CBOR.writeValueAsBytes(header());
		assertThrows(IOException.class, () -> parser.parse(encode(header, null, new byte[] { 1 })));
		assertThrows(IOException.class, () -> parser.parse(encode(null, header, new byte[] { 1 })));
		assertThrows(IOException.class, () -> parser.parse(encode(header, null)));
	}

	@Test
	public void testSkipsElementWhichIsCborNull() throws Exception {
		// a byte string with CBOR null in it is not an Issuer Signature Protected Header
		byte[] cborNull = CBOR.writeValueAsBytes(null);

		assertFalse(parser.parse(encode(cborNull, new byte[] { 1 })).hasIssuerSignatureProtectedHeader());

		MobileTicketBundle bundle = parser.parse(encode(cborNull, CBOR.writeValueAsBytes(header()), new byte[] { 1 }));
		assertEquals("10", bundle.getIssuerSignatureProtectedHeader().getIid());
	}

	@Test
	public void testEmptyKidOrIidIsNoIssuerSignatureProtectedHeader() throws Exception {
		Map<String, Object> emptyKid = header();
		emptyKid.put("kid", "");
		assertFalse(parser.parse(encode(CBOR.writeValueAsBytes(emptyKid), new byte[] { 1 })).hasIssuerSignatureProtectedHeader());

		Map<String, Object> emptyIid = header();
		emptyIid.put("iid", "");
		assertFalse(parser.parse(encode(CBOR.writeValueAsBytes(emptyIid), new byte[] { 1 })).hasIssuerSignatureProtectedHeader());
	}

	private static Map<String, Object> header() {
		Map<String, Object> tpk = new LinkedHashMap<>();
		tpk.put("kty", "EC");
		tpk.put("crv", "P-256");
		tpk.put("x", "x");
		tpk.put("y", "y");

		Map<String, Object> header = new LinkedHashMap<>();
		header.put("alg", "ES256");
		header.put("iid", "10");
		header.put("kid", "10:test");
		header.put("miv", 6);
		header.put("tpk", tpk);
		return header;
	}

	// the representation (length encoding) of the Issuer Signed Ticket Bundle array (MTS1 section 2.3)

	@Test
	public void testSignedDataWithTheRecommendedArrayLengthEncoding() throws Exception {
		MobileTicketBundle bundle = parser.parse(hex(GET_NEXT_DATA));

		assertEquals(CborArrayLengthEncoding.ONE_BYTE, bundle.getArrayLengthEncoding());
		assertArrayEquals(new MobileTicketBundleWriter().writeSignedData(bundle.getSignedElements()), bundle.getSignedData());
	}

	@Test
	public void testSignedDataWithOtherArrayLengthEncodings() throws Exception {
		// the signed elements are empty maps (A0), the signature is 03
		assertSignedData("8341A041A04103", "8241A041A0", CborArrayLengthEncoding.ONE_BYTE);
		assertSignedData("980341A041A04103", "980241A041A0", CborArrayLengthEncoding.TWO_BYTES);
		assertSignedData("99000341A041A04103", "99000241A041A0", CborArrayLengthEncoding.THREE_BYTES);
		assertSignedData("9A0000000341A041A04103", "9A0000000241A041A0", CborArrayLengthEncoding.FIVE_BYTES);
		assertSignedData("9B000000000000000341A041A04103", "9B000000000000000241A041A0", CborArrayLengthEncoding.NINE_BYTES);
		assertSignedData("9F41A041A04103FF", "9F41A041A0FF", CborArrayLengthEncoding.INDEFINITE_LENGTH);
	}

	@Test
	public void testRejectsElementsWhichAreNotByteStringsAsMalformed() throws Exception {
		// an array of integers or a text string, which Jackson would otherwise turn into bytes; malformed rather than unsupported
		for (String p : new String[] { "8382010241A04103", "83624A0A41A04103", "83F641A04103" }) {
			IOException e = assertThrows(IOException.class, () -> parser.parse(encodeP(hex(p))), p);
			assertFalse(e instanceof UnsupportedElementEncodingException, p);
		}
	}

	@Test
	public void testSignedDataAndSignedElementsCannotBeChangedApart() throws Exception {
		MobileTicketBundle bundle = parser.parse(encodeP(hex("980341A041A04103")));

		bundle.getSignedElements()[1][0] = 0x01;
		bundle.getSignature()[0] = 0x01;

		assertArrayEquals(hex("A0"), bundle.getSignedElements()[1]);
		assertArrayEquals(hex("980241A041A0"), bundle.getSignedData());
		assertArrayEquals(new byte[] { 3 }, bundle.getSignature());

		byte[][] signedElements = new byte[][] { hex("A0"), hex("A0") };
		byte[] signature = new byte[] { 3 };
		MobileTicketBundle created = new MobileTicketBundle(signedElements, signature, null);

		signedElements[1][0] = 0x01;
		signature[0] = 0x01;

		assertArrayEquals(hex("A0"), created.getSignedElements()[1]);
		assertArrayEquals(hex("8241A041A0"), created.getSignedData());
		assertArrayEquals(new byte[] { 3 }, created.getSignature());
	}

	@Test
	public void testRejectsElementsWhichCannotBeReproduced() throws Exception {
		// valid CBOR, but the issuer signed the elements as they are encoded, which is not known from their values
		// a signed element with a longer length than needed
		assertThrows(UnsupportedElementEncodingException.class, () -> parser.parse(encodeP(hex("835801A041A04103"))));
		// a signed element as an indefinite length byte string
		assertThrows(UnsupportedElementEncodingException.class, () -> parser.parse(encodeP(hex("835F42A161426101FF41A04104"))));
		// the signature with a longer length than needed
		assertThrows(UnsupportedElementEncodingException.class, () -> parser.parse(encodeP(hex("8341A041A0580103"))));
	}

	@Test
	public void testRejectsMalformedIssuerSignedTicketBundle() throws Exception {
		for (String p : new String[] { "", "A0", "41", "83410141", "9F41014102", "9C", "835A0000000141", "825F4101FF" }) {
			assertThrows(IOException.class, () -> parser.parse(encodeP(hex(p))), p);
		}
	}

	@Test
	public void testTrailingBytesAfterIssuerSignedTicketBundleAreRejected() throws Exception {
		// a data item after the array is not signed by the issuer
		assertThrows(IOException.class, () -> parser.parse(encodeP(hex("8241A0410300"))));
		assertThrows(IOException.class, () -> parser.parse(encodeP(hex("9F41A04103FF00"))));

		// without it, the bundle is accepted
		assertArrayEquals(hex("8141A0"), parser.parse(encodeP(hex("8241A04103"))).getSignedData());
	}

	@Test
	public void testRejectsOuterFieldsWhichAreNotByteStrings() throws Exception {
		byte[] validP = hex("8241A04103");
		String base64P = Base64.getEncoder().encodeToString(validP);

		Map<String, Object> base64OuterP = new LinkedHashMap<>();
		base64OuterP.put("p", base64P);
		assertThrows(IOException.class, () -> parser.parse(CBOR.writeValueAsBytes(base64OuterP)));

		Map<String, Object> intArrayOuterP = new LinkedHashMap<>();
		intArrayOuterP.put("p", new int[] { 0x82, 0x41, 0xA0, 0x41, 0x03 });
		assertThrows(IOException.class, () -> parser.parse(CBOR.writeValueAsBytes(intArrayOuterP)));

		Map<String, Object> textOuterV = new LinkedHashMap<>();
		textOuterV.put("v", Base64.getEncoder().encodeToString(CBOR.writeValueAsBytes("1")));
		textOuterV.put("p", validP);
		assertThrows(IOException.class, () -> parser.parse(CBOR.writeValueAsBytes(textOuterV)));

		Map<String, Object> intArrayOuterV = new LinkedHashMap<>();
		intArrayOuterV.put("v", new int[] { 0x61, 0x31 });
		intArrayOuterV.put("p", validP);
		assertThrows(IOException.class, () -> parser.parse(CBOR.writeValueAsBytes(intArrayOuterV)));

		// present v containing CBOR null must be rejected (unlike absent v)
		Map<String, Object> nullOuterV = new LinkedHashMap<>();
		nullOuterV.put("v", null);
		nullOuterV.put("p", validP);
		assertThrows(IOException.class, () -> parser.parse(CBOR.writeValueAsBytes(nullOuterV)));

		// CBOR simple values (e.g. 0xF0 / undefined 0xF7) are not byte strings
		// { "p": simple(16) } and { "v": simple(16), "p": validP } and p = [ simple(16), h'03' ]
		assertThrows(IOException.class, () -> parser.parse(hex("A16170F0")));
		assertThrows(IOException.class, () -> parser.parse(hex("A26176F06170458241A04103")));
		assertThrows(IOException.class, () -> parser.parse(encodeP(hex("82F04103"))));
	}

	@Test
	public void testRejectsDuplicateContainerKeys() throws Exception {
		// { "p": 1, "p": h'8241A04103' }
		assertThrows(IOException.class, () -> parser.parse(hex("A26170016170458241A04103")));
		// { "p": h'8241A04103', "p": h'8241A04103' }
		assertThrows(IOException.class, () -> parser.parse(hex("A26170458241A041036170458241A04103")));
		// { "v": h'6131', "v": h'6132', "p": h'8241A04103' }
		assertThrows(IOException.class, () -> parser.parse(hex("A3617642613161764261326170458241A04103")));
		// { "x": 1, "x": 2, "p": h'8241A04103' }
		assertThrows(IOException.class, () -> parser.parse(hex("A36178016178026170458241A04103")));
	}

	@Test
	public void testSkipsLargeUnknownContainerFieldsWithoutRetainingTree() throws Exception {
		// { "x": [ [], [], ... (200_000 empty arrays) ], "p": h'8241A04103' }
		int emptyArrays = 200_000;
		byte[] prefix = hex("A261789A00030D40"); // map(2), "x", array(200_000)
		byte[] suffix = hex("6170458241A04103"); // "p", h'8241A04103'
		byte[] cbor = new byte[prefix.length + emptyArrays + suffix.length];
		System.arraycopy(prefix, 0, cbor, 0, prefix.length);
		Arrays.fill(cbor, prefix.length, prefix.length + emptyArrays, (byte) 0x80);
		System.arraycopy(suffix, 0, cbor, prefix.length + emptyArrays, suffix.length);

		MobileTicketBundle bundle = parser.parse(cbor);
		assertNull(bundle.getMajorVersion());
		assertArrayEquals(hex("8141A0"), bundle.getSignedData());

		// truncated unknown field must still be rejected
		byte[] truncated = new byte[prefix.length + 10];
		System.arraycopy(cbor, 0, truncated, 0, truncated.length);
		assertThrows(IOException.class, () -> parser.parse(truncated));
	}

	@Test
	public void testRejectsTrailingBytesInContainerVersionAndHeader() throws Exception {
		byte[] validContainer = Hex.decode(GET_NEXT_DATA);
		byte[] withTrailing = new byte[validContainer.length + 1];
		System.arraycopy(validContainer, 0, withTrailing, 0, validContainer.length);
		assertThrows(IOException.class, () -> parser.parse(withTrailing));

		Map<String, Object> trailingV = new LinkedHashMap<>();
		trailingV.put("v", hex("613100"));
		trailingV.put("p", hex("8241A04103"));
		assertThrows(IOException.class, () -> parser.parse(CBOR.writeValueAsBytes(trailingV)));

		byte[] headerBytes = CBOR.writeValueAsBytes(header());
		byte[] headerWithTrailing = new byte[headerBytes.length + 1];
		System.arraycopy(headerBytes, 0, headerWithTrailing, 0, headerBytes.length);
		assertThrows(IOException.class, () -> parser.parse(encode(headerWithTrailing, new byte[] { 1 })));

		assertThrows(IOException.class, () -> parser.parse(null));
		assertThrows(IOException.class, () -> parser.parse(new byte[0]));
	}

	@Test
	public void testMobileTicketBundleHandlesNullFieldsSafely() {
		MobileTicketBundle allNull = new MobileTicketBundle(null, null, null, null);
		assertNotNull(allNull.toString());
		assertThrows(IllegalArgumentException.class, allNull::getSignedData);

		MobileTicketBundle nullElement = new MobileTicketBundle(new byte[][] { null }, null, null);
		assertNotNull(nullElement.toString());
		assertThrows(IllegalArgumentException.class, nullElement::getSignedData);
	}

	private void assertSignedData(String p, String signedData, CborArrayLengthEncoding arrayLengthEncoding) throws Exception {
		MobileTicketBundle bundle = parser.parse(encodeP(hex(p)));

		assertEquals(arrayLengthEncoding, bundle.getArrayLengthEncoding(), p);
		assertArrayEquals(hex(signedData), bundle.getSignedData(), p);
		assertArrayEquals(hex("A0"), bundle.getSignedElements()[1], p);
		assertArrayEquals(new byte[] { 3 }, bundle.getSignature(), p);
	}

	private static byte[] hex(String hex) {
		byte[] bytes = new byte[hex.length() / 2];
		for (int i = 0; i < bytes.length; i++) {
			bytes[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
		}
		return bytes;
	}

	private static byte[] encodeP(byte[] p) throws Exception {
		Map<String, Object> outer = new LinkedHashMap<>();
		outer.put("p", p);
		return CBOR.writeValueAsBytes(outer);
	}

	private static byte[] encode(byte[]... elements) throws Exception {
		Map<String, Object> outer = new LinkedHashMap<>();
		outer.put("p", CBOR.writeValueAsBytes(elements));
		return CBOR.writeValueAsBytes(outer);
	}

}
