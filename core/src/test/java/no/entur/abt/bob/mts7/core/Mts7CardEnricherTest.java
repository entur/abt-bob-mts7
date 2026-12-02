package no.entur.abt.bob.mts7.core;

import no.entur.abt.bob.mts7.api.LifecycleStatus;
import no.entur.abt.bob.mts7.api.Mts7Card;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.MalformedCardResponseException;
import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;

public class Mts7CardEnricherTest {

	// the 16 bytes of the application identifier: A0000007810101 + version, pid and serial
	private static final String APPLICATION_IDENTIFIER = "A0000007810101000A0000175F96B61D";

	private static final String AID = "A0000007810101000A0000175F96B61D";

	@Test
	public void test() throws Exception {

		Mts7CardEnricher enricher = new Mts7CardEnricher();

		Mts7Card card = new Mts7Card();

		byte[] response = ByteArrayHexStringConverter
				.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");

		enricher.enrichSelectApplicationResponseApdu(card, response);

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
		assertEquals(0x000A, card.getParticipantIdentifier());
		assertEquals(0x1, card.getVersion());

		assertEquals(0x24, card.getSignatureCounter());
		assertEquals(LifecycleStatus.NO_INFORMATION_GIVEN, card.getLifeCycleStatus());

		assertEquals(0x0105, card.getMaximumCommandApduLength());
		assertEquals(0x0102, card.getMaximumResponseApduLength());
	}

	private LifecycleStatus parseLifecycleStatus(String lifecycleStatusByte) throws Exception {
		Mts7CardEnricher enricher = new Mts7CardEnricher();

		Mts7Card card = new Mts7Card();

		byte[] response = ByteArrayHexStringConverter
				.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01" + lifecycleStatusByte + "7F660802020105020201029000");

		enricher.enrichSelectApplicationResponseApdu(card, response);

		return card.getLifeCycleStatus();
	}

	@Test
	public void testLifecycleStatus() throws Exception {
		assertEquals(LifecycleStatus.NO_INFORMATION_GIVEN, parseLifecycleStatus("00"));
		assertEquals(LifecycleStatus.INITIALIZATION, parseLifecycleStatus("03"));
		assertEquals(LifecycleStatus.OPERATIONAL, parseLifecycleStatus("05"));
		assertEquals(LifecycleStatus.TERMINATION, parseLifecycleStatus("0C"));
	}

	@Test
	public void testUnknownLifecycleStatus() throws Exception {
		assertNull(parseLifecycleStatus("FF"));
	}

	// the card as far as it was enriched, also if the response is rejected
	private Mts7Card enrichPayload(String hex) {
		Mts7Card card = new Mts7Card();

		try {
			new Mts7CardEnricher().enrichSelectApplicationResponsePayload(card, ByteArrayHexStringConverter.hexStringToByteArray(hex));
		} catch (InvalidCardMts7Exception | InsufficientCardCommandsException e) {
			// rejected: the card as far as it was enriched
		}

		return card;
	}

	// without a valid application identifier, the response is rejected
	private static void assertRejected(String hex) {
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponsePayload(new Mts7Card(), ByteArrayHexStringConverter.hexStringToByteArray(hex)));

		assertEquals("Missing or malformed application identifier in the select application response", e.getMessage());
	}

	@Test
	public void testCompleteApplicationIdentifier() {
		// guard for the tests below: 64 <len> 6E <len> 4F 10 <16 bytes>
		Mts7Card card = enrichPayload("64146E124F10" + APPLICATION_IDENTIFIER);

		assertEquals(0x1, card.getVersion());
		assertEquals(0x000A, card.getParticipantIdentifier());
		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
	}

	@Test
	public void testApplicationIdentifierTooShort() {
		// 15 of the 16 bytes
		Mts7Card card = enrichPayload("64136E114F0F" + APPLICATION_IDENTIFIER.substring(0, 30));
		assertRejected("64136E114F0F" + APPLICATION_IDENTIFIER.substring(0, 30));

		assertNull(card.getVersion());
		assertNull(card.getParticipantIdentifier());
		assertNull(card.getSerial());
	}

	@Test
	public void testEmptyApplicationIdentifier() {
		Mts7Card card = enrichPayload("64046E024F00");
		assertRejected("64046E024F00");

		assertNull(card.getVersion());
		assertNull(card.getSerial());
	}

	@Test
	public void testApplicationIdentifierOfAnotherApplication() {
		// 16 bytes, but not of MTS7 (section 3.1.2): all zeroes, another RID, and another application
		for (String applicationIdentifier : new String[] { "00".repeat(16), "A0000007820101000A0000175F96B61D", "A0000007810201000A0000175F96B61D" }) {
			Mts7Card card = enrichPayload("64146E124F10" + applicationIdentifier);
			assertRejected("64146E124F10" + applicationIdentifier);

			assertNull(card.getParticipantIdentifier(), applicationIdentifier);
			assertNull(card.getSerial(), applicationIdentifier);
		}
	}

	@Test
	public void testApplicationIdentifierTooLong() {
		// 17 bytes, which is not an application identifier of MTS7, nor of ISO/IEC 7816-4 (at most 16 bytes)
		Mts7Card card = enrichPayload("64156E134F11" + APPLICATION_IDENTIFIER + "00");
		assertRejected("64156E134F11" + APPLICATION_IDENTIFIER + "00");

		assertNull(card.getSerial());
	}

	@Test
	public void testApplicationIdentifierTooShortDoesNotHideTheRest() {
		// a too short application identifier, followed by the life-cycle status
		Mts7Card card = enrichPayload("64086E064F01018A0105");
		assertRejected("64086E064F01018A0105");

		assertNull(card.getSerial());
		assertEquals(LifecycleStatus.OPERATIONAL, card.getLifeCycleStatus());
	}

	@Test
	public void testEmptyLifecycleStatus() {
		// no byte for the status, so the byte which follows (05, the next tag, which would be operational) is not the status. There is no application
		// identifier, so the response is rejected, but the card is enriched as far as it goes
		Mts7Card card = enrichPayload("64066E048A000500");
		assertRejected("64066E048A000500");

		assertNull(card.getLifeCycleStatus());
	}

	@Test
	public void testMissingApplicationIdentifierIsInvalidCard() throws Exception {
		// with the status word, as for enrichSelectApplicationResponseApdu: application-related data without a valid application identifier, or malformed
		String[] responses = { "64056E038A01009000", "640B6E094F07A00000078101019000", "6429" + "9000", "648480000000" + "6E124F10" + AID + "9000",
				"64086E064F84800000009000", "01020304059000" };

		for (String response : responses) {
			Mts7Card card = new Mts7Card();
			InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
					() -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, ByteArrayHexStringConverter.hexStringToByteArray(response)),
					response);

			assertTrue(e.getMessage().contains("application identifier") || e.getMessage().startsWith("Malformed"), e.getMessage());
			assertNull(card.getSerial());
		}
	}

	@Test
	public void testNoApplicationRelatedDataIsReaderProblem() throws Exception {
		// the card need not return the application-related data (MTS7 section 4.1.1): empty, padding (ISO/IEC 7816-4 section 5.2.2), or another template
		String[] responses = { "9000", "FFFFFFFFFF9000", "00009000", "6F038401009000" };

		for (String response : responses) {
			Mts7Card card = new Mts7Card();
			assertThrows(InsufficientCardCommandsException.class,
					() -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, ByteArrayHexStringConverter.hexStringToByteArray(response)),
					response);
			assertNull(card.getSerial());
		}
		assertThrows(InsufficientCardCommandsException.class, () -> new Mts7CardEnricher().enrichSelectApplicationResponsePayload(new Mts7Card(), null));
	}

	@Test
	public void testResponseWithoutStatusWordIsReaderProblem() throws Exception {
		assertThrows(MalformedCardResponseException.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(new Mts7Card(), new byte[] { (byte) 0x90 }));
		assertThrows(MalformedCardResponseException.class, () -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(new Mts7Card(), null));
	}

	@Test
	public void testApplicationRelatedDataWithoutFileManagementTemplate() throws Exception {
		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, ByteArrayHexStringConverter.hexStringToByteArray("6E124F10" + AID + "9000"));

		assertNotNull(card.getSerial());
	}

	@Test
	public void testApplicationRelatedDataFromGetData() throws Exception {
		// the select application response does not have it, so it was retrieved with GET DATA
		for (String select : new String[] { "", "FFFF", "6F03840100", "640080" }) {
			Mts7Card card = new Mts7Card();
			new Mts7CardEnricher().enrich(card, ByteArrayHexStringConverter.hexStringToByteArray(select),
					ByteArrayHexStringConverter.hexStringToByteArray("6E124F10" + AID));

			assertNotNull(card.getSerial(), select);
		}

		// what GET DATA returns is the card's
		assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrich(new Mts7Card(), new byte[0], ByteArrayHexStringConverter.hexStringToByteArray("6E038A0100")));
		assertThrows(InvalidCardMts7Exception.class, () -> new Mts7CardEnricher().enrich(new Mts7Card(), new byte[0], new byte[0]));
	}

	@Test
	public void testWellFormed() {
		for (String data : new String[] { "", "FF", "00FF", "6400", "6402AA00", "6F03840100", "6F01AA", "7F660100", "5F2A0201AA", "4F8110" + "00".repeat(16),
				"FF6400FF", "6401FF" }) {
			assertTrue(Mts7CardEnricher.isWellFormed(ByteArrayHexStringConverter.hexStringToByteArray(data)), data);
		}
		// also the data objects in the File Management Data (64), where the application-related data is
		for (String data : new String[] { "64", "6401", "6402AA", "7F", "7F66", "6480", "6485000000000000", "648480000000", "0102030405", "6401AA", "64026E05",
				"6403FF6E05" }) {
			assertFalse(Mts7CardEnricher.isWellFormed(ByteArrayHexStringConverter.hexStringToByteArray(data)), data);
		}
	}

	@Test
	public void testPadding() throws Exception {
		// '00' or 'FF' before, between and after data objects (ISO/IEC 7816-4 section 5.2.2), as a reader which looks for the application-related data in
		// the select application response skips them; otherwise a card could make it look as if the reader did not retrieve it
		String applicationIdentifier = "4F10" + AID;
		for (String data : new String[] { "FF6E12" + applicationIdentifier, "006E12" + applicationIdentifier, "FFFF6E12" + applicationIdentifier + "FF",
				"6416FF6E12" + applicationIdentifier + "FF", "6E14FF" + applicationIdentifier + "00", "64166E13FF" + applicationIdentifier + "FF" }) {
			Mts7Card card = new Mts7Card();
			new Mts7CardEnricher().enrich(card, ByteArrayHexStringConverter.hexStringToByteArray(data), null);

			assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()), data);
			assertEquals(0x000A, card.getParticipantIdentifier(), data);
		}
	}

	@Test
	public void testRuntimeExceptionIsBug() throws Exception {
		// the parsing does not fail with a RuntimeException, so one is a bug (here in a subclass), not a problem on the card side
		Mts7CardEnricher enricher = new Mts7CardEnricher() {
			@Override
			protected boolean parseApplicationRelatedData(Mts7Card card, byte[] data, int offset, int end) {
				throw new ArrayIndexOutOfBoundsException(-1);
			}
		};

		assertThrows(ArrayIndexOutOfBoundsException.class, () -> enricher.enrichSelectApplicationResponseApdu(new Mts7Card(), ByteArrayHexStringConverter
				.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000")));

		// not even when GET DATA of the application-related data could make up for the select application response
		assertThrows(ArrayIndexOutOfBoundsException.class, () -> enricher.enrich(new Mts7Card(),
				ByteArrayHexStringConverter.hexStringToByteArray("64146E124F10" + AID), ByteArrayHexStringConverter.hexStringToByteArray("6E124F10" + AID)));
		assertThrows(ArrayIndexOutOfBoundsException.class,
				() -> enricher.checkIncomplete(ByteArrayHexStringConverter.hexStringToByteArray("6E124F10" + AID), null, true));
	}

	@Test
	public void testMalformedFileManagementTemplate() throws Exception {
		// the application-related data in it is longer than the File Management Data, which is a problem of the card, unless GET DATA makes up for it
		byte[] select = ByteArrayHexStringConverter.hexStringToByteArray("64026E05");

		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class, () -> new Mts7CardEnricher().enrich(new Mts7Card(), select, null));
		assertEquals("Malformed select application response", e.getMessage());

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, select, ByteArrayHexStringConverter.hexStringToByteArray("6E124F10" + AID));
		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
	}

	@Test
	public void testCheckIncomplete() throws Exception {
		Mts7CardEnricher enricher = new Mts7CardEnricher();

		byte[] valid = ByteArrayHexStringConverter.hexStringToByteArray("64146E124F10" + AID);
		byte[] withoutApplicationIdentifier = ByteArrayHexStringConverter.hexStringToByteArray("6E038A0100");
		byte[] malformed = ByteArrayHexStringConverter.hexStringToByteArray("640080");
		byte[] empty = new byte[0];

		for (boolean getDataMayFollow : new boolean[] { true, false }) {
			// application-related data which is not valid, whatever else the card would have returned
			assertThrows(InvalidCardMts7Exception.class, () -> enricher.checkIncomplete(withoutApplicationIdentifier, null, getDataMayFollow));
			assertThrows(InvalidCardMts7Exception.class, () -> enricher.checkIncomplete(empty, withoutApplicationIdentifier, getDataMayFollow));
			assertThrows(InvalidCardMts7Exception.class, () -> enricher.checkIncomplete(malformed, withoutApplicationIdentifier, getDataMayFollow));

			// nothing which shows that the card is not valid: what is missing was not read
			assertDoesNotThrow(() -> enricher.checkIncomplete(null, null, getDataMayFollow));
			assertDoesNotThrow(() -> enricher.checkIncomplete(empty, null, getDataMayFollow));
			assertDoesNotThrow(() -> enricher.checkIncomplete(valid, null, getDataMayFollow));
			assertDoesNotThrow(() -> enricher.checkIncomplete(malformed, ByteArrayHexStringConverter.hexStringToByteArray("6E124F10" + AID), getDataMayFollow));
		}

		// a malformed select application response, for which GET DATA of the application-related data could still make up, or no longer
		assertDoesNotThrow(() -> enricher.checkIncomplete(malformed, null, true));
		assertThrows(InvalidCardMts7Exception.class, () -> enricher.checkIncomplete(malformed, null, false));
	}

	@Test
	public void testMalformedDataAfterTheApplicationIdentifierIsIgnored() throws Exception {
		// only the application identifier is required: an overflowing length in the extended length information which follows it is ignored
		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card,
				ByteArrayHexStringConverter.hexStringToByteArray("641B6E19" + "4F10" + AID + "7F668480000000" + "9000"));

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
		assertEquals(0x000A, card.getParticipantIdentifier());
		assertNull(card.getLifeCycleStatus());
	}

}
