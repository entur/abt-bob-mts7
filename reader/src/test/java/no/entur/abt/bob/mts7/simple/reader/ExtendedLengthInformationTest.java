package no.entur.abt.bob.mts7.simple.reader;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.core.Mts7CardEnricher;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;
import no.entur.abt.bob.mts7.test.record.CardRecordingFactory;
import no.entur.abt.bob.mts7.test.record.RecordedResponses;

/**
 * The reader asks for the MTB with an extended Le only if both the reader and the card say that they support extended length: the card in the extended length
 * information (7F66) of its application-related data (6E), which says the maximum length of a response APDU.
 */

public class ExtendedLengthInformationTest {

	// the select application response of a Fidesmo card, which says that its responses are at most 256 bytes, with its lifecycle status (8A) last
	private static final byte[] FIDESMO = hexStringToByteArray(
			"64296E274F10A00000078101010024000114A55E1EBC7A05930300001A7F660802020100020201008A01059000");

	// the select application response of the Norway prototype 1 card, which says that its responses are at most 256 bytes too, with its lifecycle status (8A)
	// right after the application identifier
	private static final byte[] NORWAY_PROTOTYPE_1 = hexStringToByteArray(
			"64296E274F10A0000007810101004700F165B70E6CB38A01007A0593030000017F660802020100020201009000");

	private static final Mts7Exchange EXTENDED_LENGTH = Mts7Exchange.withExtendedLength(command -> new byte[] { (byte) 0x90, 0x00 }, true);

	private static final Mts7Exchange SHORT_LENGTH = Mts7Exchange.withExtendedLength(command -> new byte[] { (byte) 0x90, 0x00 }, false);

	private final EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1));

	@Test
	public void testRecordedCards() throws Exception {
		assertEquals(256, Mts7ApduExchangesFactory.getMaximumResponseApduLength(FIDESMO));
		assertEquals(256, Mts7ApduExchangesFactory.getMaximumResponseApduLength(NORWAY_PROTOTYPE_1));
		assertEquals(256, Mts7ApduExchangesFactory.getMaximumResponseApduLength(getSelectApplicationResponse("/recordings/participant-71-00F165B70E6CB3.json")));
		assertEquals(258, Mts7ApduExchangesFactory.getMaximumResponseApduLength(getSelectApplicationResponse("/recordings/participant-10-0000175F96B61D.json")));
		assertEquals(256, Mts7ApduExchangesFactory.getMaximumResponseApduLength(getSelectApplicationResponse("/recordings/participant-36-000114C5C31EBB.json")));
	}

	@Test
	public void testApplicationRelatedData() throws Exception {
		byte[] applicationRelatedData = applicationRelatedData(1024);

		// as such, as the response to GET DATA of it, and in File Management Data, as the select application response
		assertEquals(1026, Mts7ApduExchangesFactory.getMaximumResponseApduLength(success(applicationRelatedData)));
		assertEquals(1026, Mts7ApduExchangesFactory.getMaximumResponseApduLength(success(EmulatedMts7CardResources.tlv(0x64, applicationRelatedData))));

		// after padding, and after another data object in the File Management Data
		assertEquals(1026, Mts7ApduExchangesFactory.getMaximumResponseApduLength(success(concat(new byte[] { (byte) 0xFF, (byte) 0xFF },
				EmulatedMts7CardResources.tlv(0x64, applicationRelatedData)))));
		assertEquals(1026, Mts7ApduExchangesFactory.getMaximumResponseApduLength(
				success(EmulatedMts7CardResources.tlv(0x64, concat(hexStringToByteArray("800100"), applicationRelatedData)))));
	}

	@Test
	public void testMaximumLengths() throws Exception {
		// one, two and three bytes, which is as long as the length of an extended response APDU gets
		assertEquals(255, Mts7ApduExchangesFactory.getMaximumResponseApduLength(withExtendedLengthInformation("02020100 0201FF")));
		assertEquals(258, Mts7ApduExchangesFactory.getMaximumResponseApduLength(withExtendedLengthInformation("02020100 02020102")));
		assertEquals(65538, Mts7ApduExchangesFactory.getMaximumResponseApduLength(withExtendedLengthInformation("0203010005 0203010002")));
	}

	@Test
	public void testCardWhichDoesNotSay() throws Exception {
		// only the status word
		assertEquals(-1, Mts7ApduExchangesFactory.getMaximumResponseApduLength(hexStringToByteArray("9000")));
		// File Control Information, without application-related data
		assertEquals(-1, Mts7ApduExchangesFactory.getMaximumResponseApduLength(hexStringToByteArray("6F038401009000")));
		// application-related data without extended length information
		assertEquals(-1, Mts7ApduExchangesFactory.getMaximumResponseApduLength(hexStringToByteArray("640A6E084F06A000000781019000")));
		// extended length information which is not in application-related data
		assertEquals(-1, Mts7ApduExchangesFactory.getMaximumResponseApduLength(hexStringToByteArray("7F660802020100020201009000")));
		// application-related data in File Management Data which is in File Management Data
		assertEquals(-1, Mts7ApduExchangesFactory.getMaximumResponseApduLength(
				success(EmulatedMts7CardResources.tlv(0x64, EmulatedMts7CardResources.tlv(0x64, applicationRelatedData(1024))))));
	}

	@Test
	public void testExtendedLengthInformationWhichDoesNotSay() throws Exception {
		// without integers, with only the maximum length of a command APDU, or with an empty one
		assertEquals(-1, Mts7ApduExchangesFactory.getMaximumResponseApduLength(withExtendedLengthInformation("")));
		assertEquals(-1, Mts7ApduExchangesFactory.getMaximumResponseApduLength(withExtendedLengthInformation("02020100")));
		assertEquals(-1, Mts7ApduExchangesFactory.getMaximumResponseApduLength(withExtendedLengthInformation("02020100 0200")));
		// larger than an int
		assertEquals(-1, Mts7ApduExchangesFactory.getMaximumResponseApduLength(withExtendedLengthInformation("02020100 02050100000000")));
	}

	@Test
	public void testExtendedLengthInformationWhichDoesNotSayFollowedByOneWhichDoes() throws Exception {
		// the first which says counts
		assertEquals(1026, Mts7ApduExchangesFactory.getMaximumResponseApduLength(success(EmulatedMts7CardResources.tlv(0x6E,
				hexStringToByteArray("7F660402020100" + "7F66080202010002020402" + "7F66080202010002020102")))));
	}

	@Test
	public void testSameLengthAsTheEnricher() throws Exception {
		// the reader and the backend read the same length from a card which has more than one: the first
		String aid = "4F10A0000007810101000A0000175F96B61D";
		String shortLengths = "7F66080202010502020102";
		String extendedLengths = "7F66080202040502020402";
		String commandLengthOnly = "7F660402020100";

		String[] responses = { tlv("64", tlv("6E", aid + shortLengths + extendedLengths)), tlv("64", tlv("6E", aid + commandLengthOnly + extendedLengths)),
				tlv("64", tlv("6E", aid + shortLengths) + tlv("6E", aid + extendedLengths)), tlv("6E", aid) + tlv("6E", aid + extendedLengths),
				"FFFF" + tlv("64", tlv("6E", aid + extendedLengths + shortLengths)), tlv("64", tlv("6E", aid)) };
		int[] expected = { 0x0102, 0x0402, 0x0102, 0x0402, 0x0402, -1 };

		for (int i = 0; i < responses.length; i++) {
			byte[] response = hexStringToByteArray(responses[i] + "9000");
			Mts7Card card = new Mts7Card();
			new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response);

			assertEquals(expected[i], Mts7ApduExchangesFactory.getMaximumResponseApduLength(response), responses[i]);
			assertEquals(expected[i], card.getMaximumResponseApduLength(), responses[i]);
		}
	}

	private static String tlv(String tag, String value) {
		return tag + String.format("%02X", value.length() / 2) + value;
	}

	@Test
	public void testIncompleteResponses() throws Exception {
		// whatever is left of the response, the length is either there or not, and reading it fails no read
		for (byte[] complete : new byte[][] { FIDESMO, NORWAY_PROTOTYPE_1, success(EmulatedMts7CardResources.tlv(0x64, applicationRelatedData(1024))) }) {
			int expected = Mts7ApduExchangesFactory.getMaximumResponseApduLength(complete);
			for (int length = 0; length < complete.length - 2; length++) {
				byte[] incomplete = success(Arrays.copyOf(complete, length));

				int maximum = Mts7ApduExchangesFactory.getMaximumResponseApduLength(incomplete);

				assertTrue(maximum == -1 || maximum == expected, "Got " + maximum + " from " + length + " bytes");
			}
		}
	}

	@Test
	public void testUseExtendedLength() throws Exception {
		// both the reader and the card must say that they support it
		assertTrue(Mts7ApduExchangesFactory.useExtendedLength(EXTENDED_LENGTH, success(applicationRelatedData(1024))));
		assertFalse(Mts7ApduExchangesFactory.useExtendedLength(SHORT_LENGTH, success(applicationRelatedData(1024))));
		assertFalse(Mts7ApduExchangesFactory.useExtendedLength(EXTENDED_LENGTH, FIDESMO));
		assertFalse(Mts7ApduExchangesFactory.useExtendedLength(EXTENDED_LENGTH, NORWAY_PROTOTYPE_1));
		assertFalse(Mts7ApduExchangesFactory.useExtendedLength(EXTENDED_LENGTH, null));
		assertFalse(Mts7ApduExchangesFactory.useExtendedLength(EXTENDED_LENGTH, hexStringToByteArray("9000")));

		// a response to a short Le is up to 256 bytes and the status word
		assertFalse(Mts7ApduExchangesFactory.useExtendedLength(EXTENDED_LENGTH, withExtendedLengthInformation("02020100 02020102")));
		assertTrue(Mts7ApduExchangesFactory.useExtendedLength(EXTENDED_LENGTH, withExtendedLengthInformation("02020100 02020103")));
	}

	@Test
	public void testExchangeWithExtendedLength() throws Exception {
		byte[] response = hexStringToByteArray("01029000");
		byte[][] received = new byte[1][];
		Mts7Exchange exchange = command -> {
			received[0] = command;
			return response;
		};
		byte[] command = hexStringToByteArray("00CC7F2100");

		// a lambda does not say that the reader supports extended length
		assertFalse(exchange.isExtendedLengthSupported());

		for (boolean extendedLength : new boolean[] { false, true }) {
			Mts7Exchange withExtendedLength = Mts7Exchange.withExtendedLength(exchange, extendedLength);

			assertEquals(extendedLength, withExtendedLength.isExtendedLengthSupported());
			assertArrayEquals(response, withExtendedLength.transceive(command));
			assertArrayEquals(command, received[0]);

			// and the exchange which records the commands for the reader says what its delegate does
			assertEquals(extendedLength, new DefaultMts7Exchange(withExtendedLength).isExtendedLengthSupported());
		}
	}

	private byte[] applicationRelatedData(int maximumResponseLength) {
		return EmulatedMts7CardResources.newBuilder(issuer)
				.withMaximumResponseLength(maximumResponseLength)
				.build()
				.getApplicationRelatedData();
	}

	private static byte[] withExtendedLengthInformation(String integers) {
		byte[] value = hexStringToByteArray(integers.replace(" ", ""));
		// the tag has two bytes
		byte[] extendedLengthInformation = concat(new byte[] { 0x7F, 0x66, (byte) value.length }, value);
		return success(EmulatedMts7CardResources.tlv(0x64, EmulatedMts7CardResources.tlv(0x6E, extendedLengthInformation)));
	}

	// the whole response, also if the card returned it in parts (61xx and GET RESPONSE)
	private static byte[] getSelectApplicationResponse(String recordingPath) throws Exception {
		return RecordedResponses.completeExchanges(new CardRecordingFactory().read(recordingPath)).get(0).getResponse();
	}

	private static byte[] success(byte[] data) {
		return concat(data, new byte[] { (byte) 0x90, 0x00 });
	}

	private static byte[] concat(byte[] first, byte[] second) {
		byte[] result = Arrays.copyOf(first, first.length + second.length);
		System.arraycopy(second, 0, result, first.length, second.length);
		return result;
	}
}
