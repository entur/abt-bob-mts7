package no.entur.abt.bob.mts7.reader;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloads;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory;
import no.entur.abt.bob.mts7.mtb.IssuerSignatureProtectedHeader;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundle;
import no.entur.abt.bob.mts7.mtb.MobileTicketBundleParser;
import no.entur.abt.bob.mts7.mtb.TokenPublicKey;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.test.SimulatedCard;
import no.entur.abt.bob.mts7.test.record.CardRecording;
import no.entur.abt.bob.mts7.test.record.CardRecordingFactory;
import no.entur.abt.bob.mts7.test.record.RecordedResponses;
import no.entur.abt.bob.mts7.test.record.TransceiveInvocation;
import no.entur.abt.bob.mts7.test.record.bob.Mts7PrettyPrinterCard;
import no.entur.abt.bob.mts7.test.record.bob.Mts7TlvPrettyPrinter;
import no.entur.abt.bob.mts7.test.util.MockRandomFactory;

/**
 * Read the Mobile Ticket Bundle from recorded cards (see {@linkplain CardRecordingIntegrationTest}), and check and print the parsed fields.
 */

public class MobileTicketBundleRecordingTest {

	private final MobileTicketBundleParser parser = new MobileTicketBundleParser();

	@Test
	public void testParticipant10Card() throws Exception {
		MobileTicketBundle bundle = readAndParse("/recordings/participant-10-0000175F96B61D.json");

		assertEquals("1", bundle.getMajorVersion());
		assertEquals(2, bundle.getSignedElements().length);
		// empty ticket bundle, definite length
		assertArrayEquals(new byte[] { (byte) 0xA0 }, bundle.getSignedElements()[1]);
		assertEquals(64, bundle.getSignature().length);

		IssuerSignatureProtectedHeader header = bundle.getIssuerSignatureProtectedHeader();
		assertEquals("ES256", header.getAlg());
		assertEquals("10", header.getIid());
		assertEquals("10:20230213", header.getKid());
		assertEquals("6", header.getMiv());
		assertEquals("20230616T110236Z", header.getNbf());
		assertNull(header.getExp());

		assertEcP256TokenPublicKey(header.getTpk(), "gRE1EKw-cG_7AUC0h57-T5WYAnQcDWYru7JwmLGgVfo", "pkQkjVch2T2da_X-KShsQAQZ0jGHZH1ywZGTdVdb6dQ");
	}

	@Test
	public void testParticipant36Card() throws Exception {
		// indefinite length arrays and maps
		MobileTicketBundle bundle = readAndParse("/recordings/participant-36-000114C5C31EBB.json");

		assertEquals("1", bundle.getMajorVersion());
		assertEquals(2, bundle.getSignedElements().length);
		// empty ticket bundle, indefinite length
		assertArrayEquals(new byte[] { (byte) 0xBF, (byte) 0xFF }, bundle.getSignedElements()[1]);
		assertEquals(64, bundle.getSignature().length);

		IssuerSignatureProtectedHeader header = bundle.getIssuerSignatureProtectedHeader();
		assertEquals("ES256", header.getAlg());
		assertEquals("36", header.getIid());
		assertEquals("h2", header.getKid());
		assertEquals("6", header.getMiv());
		assertNull(header.getNbf());
		assertNull(header.getExp());

		assertEcP256TokenPublicKey(header.getTpk(), "FO9oiGZWWKU71dx7XWgCX8LabFTU3R-JR3xVDZv4wbw", "ASYQEMbnkhAz7YuHBjQBbCUa-mN3oB64ast5oAocrII");
	}

	@Test
	public void testParticipant71Card() throws Exception {
		// definite length arrays and maps, as the card of participant 10, but without a not-before date: the MTB is 242 bytes, and comes in one response
		MobileTicketBundle bundle = readAndParse("/recordings/participant-71-00F165B70E6CB3.json");

		assertEquals("1", bundle.getMajorVersion());
		assertEquals(2, bundle.getSignedElements().length);
		// empty ticket bundle, definite length
		assertArrayEquals(new byte[] { (byte) 0xA0 }, bundle.getSignedElements()[1]);
		assertEquals(64, bundle.getSignature().length);

		IssuerSignatureProtectedHeader header = bundle.getIssuerSignatureProtectedHeader();
		assertEquals("ES256", header.getAlg());
		assertEquals("71", header.getIid());
		assertEquals("mtb-prd-20261125", header.getKid());
		assertEquals("6", header.getMiv());
		assertNull(header.getNbf());
		assertNull(header.getExp());

		assertEcP256TokenPublicKey(header.getTpk(), "tsvMV78eG2C09ntBo_XC6UhNarl1obMz5CKsByjau48", "9SpmhazMsHp1QjxC1MOJNc4wVfQATYgttHdJpuOFntg");
	}

	@Test
	public void testRecordedMobileTicketBundle() throws Exception {
		// in a single response, as the card sent it, or as javax.smartcardio returned it when it asked for the rest itself
		CardRecording participant10 = new CardRecordingFactory().read("/recordings/participant-10-0000175F96B61D.json");
		assertEquals(258, RecordedResponses.mobileTicketBundle(participant10).length);

		CardRecording participant71 = new CardRecordingFactory().read("/recordings/participant-71-00F165B70E6CB3.json");
		byte[] mtb = RecordedResponses.mobileTicketBundle(participant71);
		assertEquals(242, mtb.length);

		// in parts, as the card of participant 71 returns it to an Le of 16 (16 bytes and 61 E2), and the 226 which are left to GET RESPONSE. A GET NEXT DATA
		// which the card rejects does not start the MTB over.
		List<TransceiveInvocation> invocations = participant71.getTransceiveInvocations();
		CardRecording inParts = new CardRecording();
		inParts.setInvocations(new ArrayList<>(List.of(
				invocation(invocations.get(0).getCommand(), invocations.get(0).getResponse()),
				invocation(ByteArrayHexStringConverter.hexStringToByteArray("00CC7F2110"), concat(Arrays.copyOf(mtb, 16), 0x61, 0xE2)),
				invocation(ByteArrayHexStringConverter.hexStringToByteArray("00C0000000"), concat(Arrays.copyOfRange(mtb, 16, 242), 0x90, 0x00)),
				invocation(ByteArrayHexStringConverter.hexStringToByteArray("00CC7F2100"), new byte[] { 0x6A, (byte) 0x88 }),
				invocation(invocations.get(2).getCommand(), invocations.get(2).getResponse()))));

		assertArrayEquals(mtb, RecordedResponses.mobileTicketBundle(inParts));

		// what is left of a response which is not asked for is not part of the MTB
		inParts.getInvocations().add(3, invocation(ByteArrayHexStringConverter.hexStringToByteArray("00C0000000"), new byte[] { 0x68, (byte) 0x83 }));
		assertArrayEquals(mtb, RecordedResponses.mobileTicketBundle(inParts));
	}

	private static TransceiveInvocation invocation(byte[] command, byte[] response) {
		TransceiveInvocation invocation = new TransceiveInvocation();
		invocation.setCommand(command);
		invocation.setResponse(response);
		return invocation;
	}

	private static byte[] concat(byte[] data, int sw1, int sw2) {
		byte[] response = Arrays.copyOf(data, data.length + 2);
		response[data.length] = (byte) sw1;
		response[data.length + 1] = (byte) sw2;
		return response;
	}

	private static void assertEcP256TokenPublicKey(TokenPublicKey tpk, String x, String y) {
		assertNotNull(tpk);
		assertEquals("EC", tpk.getKty());
		assertEquals("P-256", tpk.getCrv());
		assertEquals(x, tpk.getX());
		assertEquals(y, tpk.getY());
		assertNull(tpk.getN());
		assertNull(tpk.getE());
	}

	/**
	 * Read a card which answers as the recorded card did (see {@linkplain SimulatedCard}): with its select application and internal authenticate responses,
	 * and its MTB in parts of at most 256 bytes (response chaining, if it is longer). Then parse the MTB.
	 */

	private MobileTicketBundle readAndParse(String recordingPath) throws Exception {
		CardRecording recording = new CardRecordingFactory().read(recordingPath);

		// the MTB of the card, which it may have returned in parts
		byte[] mtb = RecordedResponses.mobileTicketBundle(recording);

		SimulatedCard card = new SimulatedCard(recording, false, 256, mtb);

		// log each command and response
		Mts7PrettyPrinterCard printerCard = Mts7PrettyPrinterCard.newBuilder().withCard(card).withPrettyPrinter(Mts7TlvPrettyPrinter.getInstance()).build();

		// with the recorded random value, the challenge of internal authenticate is as recorded too
		Mts7ApduExchanges mts7ApduExchanges = new Mts7ApduExchangesFactory(MockRandomFactory.newInstance(recording.getRandomValue()))
				.createCard(new DefaultMts7Card(printerCard), null);

		Mts7ApduPayloads mts7ApduPayloads = new Mts7ApduPayloadsFactory().createCard(mts7ApduExchanges);

		assertTrue(mts7ApduPayloads.hasGetDataOutput(), "No 'get data' output read from the card");

		byte[] getDataOutput = mts7ApduPayloads.getGetDataOutput();
		assertArrayEquals(mtb, getDataOutput);

		MobileTicketBundle bundle = parser.parse(getDataOutput);
		assertNotNull(bundle.getIssuerSignatureProtectedHeader(), "No Issuer Signature Protected Header found");

		print(getDataOutput, bundle);

		return bundle;
	}

	private static void print(byte[] getDataOutput, MobileTicketBundle bundle) {
		System.out.println("Raw MTB: " + ByteArrayHexStringConverter.toHexString(getDataOutput));
		System.out.println("Parsed MTB: " + bundle);
	}
}
