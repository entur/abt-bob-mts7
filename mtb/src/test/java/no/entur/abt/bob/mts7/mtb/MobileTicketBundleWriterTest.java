package no.entur.abt.bob.mts7.mtb;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

public class MobileTicketBundleWriterTest {

	// ECDSA with the r||s signature encoding used by JWS and BoB
	private static final String ES256 = "SHA256withECDSAinP1363Format";

	// genuine card, issuer 10 (without the status words)
	private static final String CARD = "A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C4603";

	// MTS7 sample of Hallandstrafiken (issuer 22), from https://github.com/bobcat-ticketing/bob-mtb-samples (test keys only)
	private static final String HLT = "a26176426131617058fa8358b3a663696964623232636b69646d6d7473372d3230313930393233636e6266703230323030313033"
			+ "543134333735385a6374706ba4636b74796245436363727665502d3235366178782b7575436e3175666b6c6c71417a4b32563733"
			+ "78535a4a337a5866707a645769585254467947336571307a4d6179782b64685f79526135615a586e634f5f3464536d544a336232"
			+ "4b6d4b70416269784b64706c485f4d6748776a4563616c67654553323536636d6976613641a05840328901596a33883760377781"
			+ "a882487bef29cc3c7cc7a308489dce6d4e6feb63da6948959ba447e092959d21c97038d8a6a8a431ef44663f7e8e8e84532cb267";

	private static final String HLT_ISSUER_X = "15xvtrO_3uAqK9fTD_rizKNNTfKr8amaDwd3xxEUoBE";
	private static final String HLT_ISSUER_Y = "khVOdad6uY0uW69J66u6WcBj2H8eZLwOEcYPwWhi6Ds";

	private final MobileTicketBundleParser parser = new MobileTicketBundleParser();
	private final MobileTicketBundleWriter writer = new MobileTicketBundleWriter();
	// checks that what the writer writes conforms to MTS1 strictly
	private final MobileTicketBundleValidator validator = new MobileTicketBundleValidator();

	@Test
	public void testRoundTripsSamples() throws Exception {
		for (String sample : new String[] { CARD, HLT }) {
			byte[] bytes = Hex.decode(sample);

			byte[] written = writer.write(parser.parse(bytes));

			assertArrayEquals(bytes, written);
			validator.validate(written);
		}
	}

	@Test
	public void testWritesHeaderAsIssuedOnCard() throws Exception {
		// this issuer uses the same order of the parameters as the writer
		MobileTicketBundle bundle = parser.parse(Hex.decode(CARD));

		assertArrayEquals(bundle.getSignedElements()[0], writer.writeIssuerSignatureProtectedHeader(bundle.getIssuerSignatureProtectedHeader()));
	}

	@Test
	public void testVerifiesSampleSignature() throws Exception {
		MobileTicketBundle bundle = parser.parse(Hex.decode(HLT));

		assertTrue(verify(bundle, p256PublicKey(HLT_ISSUER_X, HLT_ISSUER_Y)));

		// miv "6" -> "7"
		byte[][] tampered = bundle.getSignedElements().clone();
		tampered[0] = tampered[0].clone();
		tampered[0][tampered[0].length - 1] = '7';
		assertFalse(verify(new MobileTicketBundle(tampered, bundle.getSignature(), null), p256PublicKey(HLT_ISSUER_X, HLT_ISSUER_Y)));
	}

	@Test
	public void testIssuesIdMobileTicketBundle() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		KeyPair issuerKey = generator.generateKeyPair();

		IssuerSignatureProtectedHeader header = header();
		byte[][] signedElements = new byte[][] { writer.writeIssuerSignatureProtectedHeader(header), MobileTicketBundleWriter.emptyTicketBundle() };

		Signature signer = Signature.getInstance(ES256);
		signer.initSign(issuerKey.getPrivate());
		signer.update(writer.writeSignedData(signedElements));

		byte[] encoded = writer.write(new MobileTicketBundle(signedElements, signer.sign(), header));
		validator.validate(encoded);

		MobileTicketBundle parsed = parser.parse(encoded);
		assertEquals(MobileTicketBundle.MAJOR_VERSION, parsed.getMajorVersion());
		assertArrayEquals(new byte[] { (byte) 0xA0 }, parsed.getSignedElements()[1]);
		assertEquals("ES256", parsed.getIssuerSignatureProtectedHeader().getAlg());
		assertEquals("4242", parsed.getIssuerSignatureProtectedHeader().getIid());
		assertEquals("6", parsed.getIssuerSignatureProtectedHeader().getMiv());
		assertEquals("P-256", parsed.getIssuerSignatureProtectedHeader().getTpk().getCrv());
		assertTrue(verify(parsed, issuerKey.getPublic()));
	}

	@Test
	public void testWritesBundlesWhichConformToMts1Strictly() throws Exception {
		// all optional parameters
		IssuerSignatureProtectedHeader header = header();
		header.setExp("20330616T110236Z");
		header.setDsp("71");
		header.setDsi("d");
		validator.validate(write(header, 64));

		// an issuer identifier for keys in the DNS, without a tpk, and RS256
		header = header();
		header.setIid("@4242");
		header.setTpk(null);
		header.setAlg("RS256");
		validator.validate(write(header, 512));

		// an RSA tpk, with a modulus of 4096 bits
		byte[] n = new byte[512];
		Arrays.fill(n, (byte) 0xA5);
		TokenPublicKey tpk = new TokenPublicKey();
		tpk.setKty("RSA");
		tpk.setN(Base64.getUrlEncoder().withoutPadding().encodeToString(n));
		tpk.setE("AQAB");
		header = header();
		header.setTpk(tpk);
		validator.validate(write(header, 64));

		// text which is not NFC normalised is written normalised
		header = header();
		header.setKid("a\u030A");
		validator.validate(write(header, 64));
	}

	@Test
	public void testWritesDefiniteLengthsInFixedOrder() throws Exception {
		IssuerSignatureProtectedHeader header = header();
		header.setExp("20261009T000000Z");

		byte[] encoded = writer.writeIssuerSignatureProtectedHeader(header);

		// definite length map with 7 entries, miv as text string
		assertEquals(0xA7, encoded[0] & 0xFF);
		assertTrue(Hex.toString(encoded).contains("636d69766136"));

		@SuppressWarnings("unchecked")
		Map<String, Object> decoded = new CBORMapper().readValue(encoded, LinkedHashMap.class);
		assertArrayEquals(new Object[] { "alg", "iid", "kid", "miv", "exp", "nbf", "tpk" }, decoded.keySet().toArray());
		@SuppressWarnings("unchecked")
		Map<String, Object> tpk = (Map<String, Object>) decoded.get("tpk");
		assertArrayEquals(new Object[] { "kty", "crv", "x", "y" }, tpk.keySet().toArray());
	}

	@Test
	public void testWritesRsaTokenPublicKey() throws Exception {
		IssuerSignatureProtectedHeader header = header();
		TokenPublicKey tpk = new TokenPublicKey();
		tpk.setKty("RSA");
		tpk.setN("n");
		tpk.setE("AQAB");
		header.setTpk(tpk);

		TokenPublicKey decoded = parser.parse(writer.write(new MobileTicketBundle(
				new byte[][] { writer.writeIssuerSignatureProtectedHeader(header), MobileTicketBundleWriter.emptyTicketBundle() }, new byte[] { 1 }, header)))
				.getIssuerSignatureProtectedHeader()
				.getTpk();

		assertEquals("RSA", decoded.getKty());
		assertEquals("n", decoded.getN());
		assertEquals("AQAB", decoded.getE());
		assertNull(decoded.getCrv());
	}

	@Test
	public void testRejectsHeaderNotConformingToSpecification() throws Exception {
		assertRejected(h -> h.setAlg(null));
		assertRejected(h -> h.setKid(null));
		assertRejected(h -> h.setIid(null));
		assertRejected(h -> h.setIid("0"));
		assertRejected(h -> h.setMiv(null));
		assertRejected(h -> h.setMiv("6.1"));
		assertRejected(h -> h.setDid("device"));
		assertRejected(h -> h.setDsi("device"));
		assertRejected(h -> h.setDsp("x"));
		assertRejected(h -> h.getTpk().setKty("OKP"));
		assertRejected(h -> h.getTpk().setCrv("P-384"));
		assertRejected(h -> h.getTpk().setY(null));
		assertRejected(h -> h.getTpk().setE("AQAB"));
	}

	@Test
	public void testAcceptsOptionalParameters() throws Exception {
		IssuerSignatureProtectedHeader header = header();
		header.setIid("@4242");
		header.setDsp("10");
		header.setDsi("device");
		header.setTpk(null);

		IssuerSignatureProtectedHeader decoded = new MobileTicketBundleParser().parse(writer.write(new MobileTicketBundle(
				new byte[][] { writer.writeIssuerSignatureProtectedHeader(header), MobileTicketBundleWriter.emptyTicketBundle() }, new byte[] { 1 }, header)))
				.getIssuerSignatureProtectedHeader();

		assertEquals("@4242", decoded.getIid());
		assertEquals("10", decoded.getDsp());
		assertEquals("device", decoded.getDsi());
		assertFalse(decoded.isDeviceSignatureProtectedHeader());
	}

	@Test
	public void testWritesSignedDataWithDefiniteLengths() throws Exception {
		assertEquals("8241014102", Hex.toString(writer.writeSignedData(new byte[][] { { 1 }, { 2 } })));

		// one element, as read from a card, for verification
		assertEquals("8141aa", Hex.toString(writer.writeSignedData(new byte[][] { { (byte) 0xAA } })));

		byte[] large = new byte[300];
		assertTrue(Hex.toString(writer.writeSignedData(new byte[][] { large, MobileTicketBundleWriter.emptyTicketBundle() })).startsWith("8259012c"));
	}

	@Test
	public void testWritesWithTheArrayLengthEncodingOfTheSignedData() throws Exception {
		// MTS1 section 2.3: the same representation (length encoding) of the array when assembling as when signing, with one element more (the signature)
		assertArrayLengthEncoding(2, "82", "83");
		assertArrayLengthEncoding(22, "96", "97");
		assertArrayLengthEncoding(254, "98fe", "98ff");
	}

	@Test
	public void testRejectsNullSignedDataInput() {
		assertThrows(IllegalArgumentException.class, () -> writer.writeSignedData(null));
		assertThrows(IllegalArgumentException.class, () -> writer.writeSignedData(new byte[0][]));
		assertThrows(IllegalArgumentException.class, () -> writer.writeSignedData(new byte[][] { { 1 }, null }));
		assertThrows(IllegalArgumentException.class, () -> writer.writeSignedData(new byte[][] { { 1 } }, null));
	}

	@Test
	public void testRejectsNullBundleAndNullSignedElements() {
		assertThrows(IllegalArgumentException.class, () -> writer.write(null));
		assertThrows(IllegalArgumentException.class, () -> writer.write(new MobileTicketBundle(new byte[][] { { 1 }, null }, new byte[] { 1 }, null)));
	}

	@Test
	public void testRejectsBundleWhoseArrayLengthEncodingCannotHoldTheSignature() throws Exception {
		// the shortest length encoding of the signed data has no room for one element more
		for (int count : new int[] { 23, 255 }) {
			MobileTicketBundle bundle = new MobileTicketBundle(emptyMaps(count), new byte[] { 1 }, null);

			assertThrows(IllegalArgumentException.class, () -> writer.write(bundle), Integer.toString(count));
		}
	}

	@Test
	public void testWritesParsedBundleWithTheCountInAnExtraByte() throws Exception {
		// 23 signed elements, which the issuer signed with the count in an extra byte (98 17), as the bundle needs that (98 18)
		StringBuilder p = new StringBuilder("9818");
		for (int i = 0; i < 23; i++) {
			p.append("41a0");
		}
		p.append("4101");

		Map<String, Object> container = new LinkedHashMap<>();
		container.put("v", new CBORMapper().writeValueAsBytes(MobileTicketBundle.MAJOR_VERSION));
		container.put("p", Hex.decode(p.toString()));
		MobileTicketBundle parsed = parser.parse(new CBORMapper().writeValueAsBytes(container));

		assertEquals(CborArrayLengthEncoding.TWO_BYTES, parsed.getArrayLengthEncoding());
		assertTrue(Hex.toString(parsed.getSignedData()).startsWith("9817"));
		assertEquals(p.toString(), Hex.toString(new CBORMapper().readTree(writer.write(parsed)).get("p").binaryValue()));
	}

	private void assertArrayLengthEncoding(int count, String signedDataHeader, String bundleHeader) throws Exception {
		byte[][] signedElements = emptyMaps(count);

		byte[] signedData = writer.writeSignedData(signedElements);
		assertTrue(Hex.toString(signedData).startsWith(signedDataHeader), signedDataHeader);

		byte[] encoded = writer.write(new MobileTicketBundle(signedElements, new byte[] { 1 }, null));
		byte[] p = new CBORMapper().readTree(encoded).get("p").binaryValue();
		assertTrue(Hex.toString(p).startsWith(bundleHeader), bundleHeader);

		assertArrayEquals(signedData, parser.parse(encoded).getSignedData());
	}

	private static byte[][] emptyMaps(int count) {
		byte[][] elements = new byte[count][];
		Arrays.fill(elements, MobileTicketBundleWriter.emptyTicketBundle());
		return elements;
	}

	@Test
	public void testWritesParsedBundleWithTheArrayLengthEncodingWhichTheIssuerSigned() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		KeyPair issuerKey = generator.generateKeyPair();

		IssuerSignatureProtectedHeader header = header();
		byte[][] signedElements = new byte[][] { writer.writeIssuerSignatureProtectedHeader(header), MobileTicketBundleWriter.emptyTicketBundle() };

		// the issuer writes the count of the array in an extra byte (98), rather than in the initial byte (82 and 83)
		byte[] recommended = writer.writeSignedData(signedElements);
		byte[] elements = Arrays.copyOfRange(recommended, 1, recommended.length);
		byte[] signedData = concat(new byte[] { (byte) 0x98, 0x02 }, elements);

		Signature signer = Signature.getInstance(ES256);
		signer.initSign(issuerKey.getPrivate());
		signer.update(signedData);
		byte[] signature = signer.sign();

		byte[] p = concat(new byte[] { (byte) 0x98, 0x03 }, elements, new byte[] { 0x58, (byte) signature.length }, signature);

		Map<String, Object> container = new LinkedHashMap<>();
		container.put("v", new CBORMapper().writeValueAsBytes(MobileTicketBundle.MAJOR_VERSION));
		container.put("p", p);
		MobileTicketBundle parsed = parser.parse(new CBORMapper().writeValueAsBytes(container));

		assertArrayEquals(signedData, parsed.getSignedData());
		assertTrue(verifySignedData(parsed, issuerKey.getPublic()));

		// written again, the signature still verifies
		byte[] written = writer.write(parsed);
		assertArrayEquals(p, new CBORMapper().readTree(written).get("p").binaryValue());

		MobileTicketBundle again = parser.parse(written);
		assertArrayEquals(signedData, again.getSignedData());
		assertTrue(verifySignedData(again, issuerKey.getPublic()));
	}

	private static byte[] concat(byte[]... parts) {
		int length = 0;
		for (byte[] part : parts) {
			length += part.length;
		}
		byte[] result = new byte[length];
		int offset = 0;
		for (byte[] part : parts) {
			System.arraycopy(part, 0, result, offset, part.length);
			offset += part.length;
		}
		return result;
	}

	private boolean verifySignedData(MobileTicketBundle bundle, PublicKey publicKey) throws Exception {
		Signature verifier = Signature.getInstance(ES256);
		verifier.initVerify(publicKey);
		verifier.update(bundle.getSignedData());
		return verifier.verify(bundle.getSignature());
	}

	@Test
	public void testNormalisesAndWritesLongStringsWithDefiniteLength() throws Exception {
		IssuerSignatureProtectedHeader header = header();
		// 'a' followed by a combining ring above is written as 'å'
		header.setKid("a\u030A");
		assertTrue(Hex.toString(writer.writeIssuerSignatureProtectedHeader(header)).contains("636b696462c3a5"));

		StringBuilder kid = new StringBuilder();
		for (int i = 0; i < 300; i++) {
			kid.append('k');
		}
		header.setKid(kid.toString());
		assertTrue(Hex.toString(writer.writeIssuerSignatureProtectedHeader(header)).contains("636b696479012c"));
	}

	@Test
	public void testRejectsIncompleteBundle() throws Exception {
		IssuerSignatureProtectedHeader header = header();
		byte[][] onlyHeader = new byte[][] { writer.writeIssuerSignatureProtectedHeader(header) };
		byte[][] signedElements = new byte[][] { onlyHeader[0], MobileTicketBundleWriter.emptyTicketBundle() };

		assertThrows(IllegalArgumentException.class, () -> writer.writeSignedData(new byte[0][]));
		assertThrows(IllegalArgumentException.class, () -> writer.write(new MobileTicketBundle(new byte[0][], new byte[] { 1 }, header)));
		assertThrows(IllegalArgumentException.class, () -> writer.write(new MobileTicketBundle(signedElements, new byte[0], header)));
		assertThrows(IllegalArgumentException.class, () -> writer.write(new MobileTicketBundle(null, signedElements, new byte[] { 1 }, header)));
	}

	// a bundle without a Ticket Bundle, which the parser accepts

	@Test
	public void testWritesBundleWithTheHeaderAsItsOnlySignedElement() throws Exception {
		IssuerSignatureProtectedHeader header = header();
		byte[][] signedElements = new byte[][] { writer.writeIssuerSignatureProtectedHeader(header) };
		byte[] signature = new byte[] { 0x01, 0x02, 0x03 };

		byte[] written = writer.write(new MobileTicketBundle(signedElements, signature, header));

		MobileTicketBundle parsed = parser.parse(written);
		assertEquals(1, parsed.getSignedElements().length);
		assertArrayEquals(signedElements[0], parsed.getSignedElements()[0]);
		assertArrayEquals(signature, parsed.getSignature());
	}

	@Test
	public void testRoundTripsBundleWithTheHeaderAsItsOnlySignedElement() throws Exception {
		// the MTB Container with v "1" and p, an array of the header and the signature
		byte[] header = writer.writeIssuerSignatureProtectedHeader(header());
		ByteArrayOutputStream p = new ByteArrayOutputStream();
		p.write(0x82);
		p.write(0x58);
		p.write(header.length);
		p.write(header);
		p.write(Hex.decode("43010203"));
		ByteArrayOutputStream container = new ByteArrayOutputStream();
		container.write(Hex.decode("A2617642613161705" + "8"));
		container.write(p.size());
		container.write(p.toByteArray());
		byte[] bytes = container.toByteArray();

		MobileTicketBundle parsed = parser.parse(bytes);

		assertArrayEquals(bytes, writer.write(parsed));
	}

	/**
	 * Write an ID MTB with the header, and a signature of the length.
	 */

	private byte[] write(IssuerSignatureProtectedHeader header, int signatureLength) {
		byte[][] signedElements = new byte[][] { writer.writeIssuerSignatureProtectedHeader(header), MobileTicketBundleWriter.emptyTicketBundle() };
		return writer.write(new MobileTicketBundle(signedElements, new byte[signatureLength], header));
	}

	private interface Modification {
		void apply(IssuerSignatureProtectedHeader header);
	}

	private void assertRejected(Modification modification) {
		IssuerSignatureProtectedHeader header = header();
		modification.apply(header);
		assertThrows(IllegalArgumentException.class, () -> writer.writeIssuerSignatureProtectedHeader(header));
	}

	private static IssuerSignatureProtectedHeader header() {
		TokenPublicKey tpk = new TokenPublicKey();
		tpk.setKty("EC");
		tpk.setCrv("P-256");
		tpk.setX("uuCn1ufkllqAzK2V73xSZJ3zXfpzdWiXRTFyG3eq0zM");
		tpk.setY("dh_yRa5aZXncO_4dSmTJ3b2KmKpAbixKdplH_MgHwjE");

		IssuerSignatureProtectedHeader header = new IssuerSignatureProtectedHeader();
		header.setAlg("ES256");
		header.setIid("4242");
		header.setKid("4242:mts7-20261008");
		header.setMiv("6");
		header.setNbf("20261008T123456Z");
		header.setTpk(tpk);
		return header;
	}

	private boolean verify(MobileTicketBundle bundle, PublicKey publicKey) throws Exception {
		Signature verifier = Signature.getInstance(ES256);
		verifier.initVerify(publicKey);
		verifier.update(writer.writeSignedData(bundle.getSignedElements()));
		return verifier.verify(bundle.getSignature());
	}

	private static PublicKey p256PublicKey(String x, String y) throws Exception {
		AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
		parameters.init(new ECGenParameterSpec("secp256r1"));
		ECParameterSpec spec = parameters.getParameterSpec(ECParameterSpec.class);

		ECPoint point = new ECPoint(new BigInteger(1, Base64.getUrlDecoder().decode(x)), new BigInteger(1, Base64.getUrlDecoder().decode(y)));
		return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(point, spec));
	}

}
