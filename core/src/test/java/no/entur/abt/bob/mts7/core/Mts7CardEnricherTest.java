package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.LifecycleStatus;
import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.apdu.ResponseAPDU;
import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.MalformedCardResponseException;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.emulator.ApplicationRelatedDataBuilder;
import no.entur.tlv.parser.LenientTlvPullParser;

/**
 * The application-related data of a card, from the select application response or from GET DATA. Which data is well-formed, and what is checked of a card
 * which was not completely read, each have a test class of their own.
 */

public class Mts7CardEnricherTest {

	// the 16 bytes of the application identifier: A0000007810101 + version, pid and serial
	private static final byte[] APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A0000007810101000A0000175F96B61D");

	// the parsing does not fail with a RuntimeException, so one is a bug (here in a subclass), not a problem on the card side
	private final Mts7CardEnricher failingEnricher = new Mts7CardEnricher() {
		@Override
		protected boolean parseApplicationRelatedData(Mts7Card card, LenientTlvPullParser payloadParser) {
			throw new ArrayIndexOutOfBoundsException(-1);
		}
	};

	@Test
	public void test() throws Exception {

		Mts7CardEnricher enricher = new Mts7CardEnricher();

		Mts7Card card = new Mts7Card();

		byte[] fileManagementData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.withSignatureCounter(0x24)
				.withLifecycleStatus(0x00)
				.withExtendedLengthInformation(0x0105, 0x0102)
				.buildFileManagementData();
		byte[] response = ResponseAPDU.newBuilder()
				.withData(fileManagementData)
				.withStatusWord(0x9000)
				.build()
				.getBytes();

		enricher.enrichSelectApplicationResponseApdu(card, response);

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
		assertEquals(0x000A, card.getParticipantIdentifier());
		assertEquals(0x1, card.getVersion());

		assertEquals(0x24, card.getSignatureCounter());
		assertEquals(LifecycleStatus.NO_INFORMATION_GIVEN, card.getLifecycleStatus());

		assertEquals(0x0105, card.getMaximumCommandApduLength());
		assertEquals(0x0102, card.getMaximumResponseApduLength());
	}

	@Test
	public void testLifecycleStatusNoInformationGiven() throws Exception {
		byte[] fileManagementData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.withSignatureCounter(0x24)
				.withLifecycleStatus(0x00)
				.withExtendedLengthInformation(0x0105, 0x0102)
				.buildFileManagementData();
		byte[] response = ResponseAPDU.newBuilder()
				.withData(fileManagementData)
				.withStatusWord(0x9000)
				.build()
				.getBytes();

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response);

		assertEquals(LifecycleStatus.NO_INFORMATION_GIVEN, card.getLifecycleStatus());
	}

	@Test
	public void testLifecycleStatusInitialization() throws Exception {
		byte[] fileManagementData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.withSignatureCounter(0x24)
				.withLifecycleStatus(0x03)
				.withExtendedLengthInformation(0x0105, 0x0102)
				.buildFileManagementData();
		byte[] response = ResponseAPDU.newBuilder()
				.withData(fileManagementData)
				.withStatusWord(0x9000)
				.build()
				.getBytes();

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response);

		assertEquals(LifecycleStatus.INITIALIZATION, card.getLifecycleStatus());
	}

	@Test
	public void testLifecycleStatusOperational() throws Exception {
		byte[] fileManagementData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.withSignatureCounter(0x24)
				.withLifecycleStatus(0x05)
				.withExtendedLengthInformation(0x0105, 0x0102)
				.buildFileManagementData();
		byte[] response = ResponseAPDU.newBuilder()
				.withData(fileManagementData)
				.withStatusWord(0x9000)
				.build()
				.getBytes();

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response);

		assertEquals(LifecycleStatus.OPERATIONAL, card.getLifecycleStatus());
	}

	@Test
	public void testLifecycleStatusTermination() throws Exception {
		byte[] fileManagementData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.withSignatureCounter(0x24)
				.withLifecycleStatus(0x0C)
				.withExtendedLengthInformation(0x0105, 0x0102)
				.buildFileManagementData();
		byte[] response = ResponseAPDU.newBuilder()
				.withData(fileManagementData)
				.withStatusWord(0x9000)
				.build()
				.getBytes();

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response);

		assertEquals(LifecycleStatus.TERMINATION, card.getLifecycleStatus());
	}

	@Test
	public void testUnknownLifecycleStatus() throws Exception {
		byte[] fileManagementData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.withSignatureCounter(0x24)
				.withLifecycleStatus(0xFF)
				.withExtendedLengthInformation(0x0105, 0x0102)
				.buildFileManagementData();
		byte[] response = ResponseAPDU.newBuilder()
				.withData(fileManagementData)
				.withStatusWord(0x9000)
				.build()
				.getBytes();

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response);

		assertNull(card.getLifecycleStatus());
	}

	@Test
	public void testCompleteApplicationIdentifier() throws Exception {
		// guard for the tests below: 64 <len> 6E <len> 4F 10 <16 bytes>
		byte[] payload = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.buildFileManagementData();

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrichSelectApplicationResponsePayload(card, payload);

		assertEquals(0x1, card.getVersion());
		assertEquals(0x000A, card.getParticipantIdentifier());
		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
	}

	@Test
	public void testApplicationIdentifierTooShort() {
		// 15 of the 16 bytes
		byte[] payload = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(Arrays.copyOf(APPLICATION_IDENTIFIER, 15))
				.buildFileManagementData();

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponsePayload(card, payload));

		assertEquals("Missing or malformed application identifier in the select application response", e.getMessage());
		assertNull(card.getVersion());
		assertNull(card.getParticipantIdentifier());
		assertNull(card.getSerial());
	}

	@Test
	public void testEmptyApplicationIdentifier() {
		byte[] payload = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(new byte[0])
				.buildFileManagementData();

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponsePayload(card, payload));

		assertEquals("Missing or malformed application identifier in the select application response", e.getMessage());
		assertNull(card.getVersion());
		assertNull(card.getSerial());
	}

	@Test
	public void testApplicationIdentifierOfAllZeroes() {
		// 16 bytes, but not of MTS7 (section 3.1.2)
		byte[] payload = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(new byte[16])
				.buildFileManagementData();

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponsePayload(card, payload));

		assertEquals("Missing or malformed application identifier in the select application response", e.getMessage());
		assertNull(card.getParticipantIdentifier());
		assertNull(card.getSerial());
	}

	@Test
	public void testApplicationIdentifierWithAnotherRid() {
		// 16 bytes, but not of MTS7 (section 3.1.2): A000000782 in place of A000000781
		byte[] payload = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(ByteArrayHexStringConverter.hexStringToByteArray("A0000007820101000A0000175F96B61D"))
				.buildFileManagementData();

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponsePayload(card, payload));

		assertEquals("Missing or malformed application identifier in the select application response", e.getMessage());
		assertNull(card.getParticipantIdentifier());
		assertNull(card.getSerial());
	}

	@Test
	public void testApplicationIdentifierOfAnotherApplication() {
		// 16 bytes, but not of MTS7 (section 3.1.2): application 02 in place of 01
		byte[] payload = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(ByteArrayHexStringConverter.hexStringToByteArray("A0000007810201000A0000175F96B61D"))
				.buildFileManagementData();

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponsePayload(card, payload));

		assertEquals("Missing or malformed application identifier in the select application response", e.getMessage());
		assertNull(card.getParticipantIdentifier());
		assertNull(card.getSerial());
	}

	@Test
	public void testApplicationIdentifierTooLong() {
		// 17 bytes, which is not an application identifier of MTS7, nor of ISO/IEC 7816-4 (at most 16 bytes)
		byte[] payload = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(Arrays.copyOf(APPLICATION_IDENTIFIER, 17))
				.buildFileManagementData();

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponsePayload(card, payload));

		assertEquals("Missing or malformed application identifier in the select application response", e.getMessage());
		assertNull(card.getSerial());
	}

	@Test
	public void testApplicationIdentifierTooShortDoesNotHideTheRest() {
		// a too short application identifier, followed by the life-cycle status
		byte[] payload = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(new byte[] { 0x01 })
				.withLifecycleStatus(0x05)
				.buildFileManagementData();

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponsePayload(card, payload));

		assertEquals("Missing or malformed application identifier in the select application response", e.getMessage());
		assertNull(card.getSerial());
		assertEquals(LifecycleStatus.OPERATIONAL, card.getLifecycleStatus());
	}

	@Test
	public void testEmptyLifecycleStatus() {
		// no byte for the status, so the byte which follows (05, the next tag, which would be operational) is not the status. There is no application
		// identifier, so the response is rejected, but the card is enriched as far as it goes
		byte[] payload = ByteArrayHexStringConverter.hexStringToByteArray("64066E048A000500");

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponsePayload(card, payload));

		assertEquals("Missing or malformed application identifier in the select application response", e.getMessage());
		assertNull(card.getLifecycleStatus());
	}

	@Test
	public void testLifecycleStatusOfMoreThanOneByteIsIgnored() throws Exception {
		// the lifecycle status is one byte: not the first of two (05, operational)
		String ardContent = "4F10" + ByteArrayHexStringConverter.toHexString(APPLICATION_IDENTIFIER) + "8A020500";
		byte[] ard = ByteArrayHexStringConverter.hexStringToByteArray("6E" + String.format("%02X", ardContent.length() / 2) + ardContent);

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, ard, null);

		assertEquals(0x000A, card.getParticipantIdentifier());
		assertNull(card.getLifecycleStatus());
	}

	@Test
	public void testApplicationRelatedDataWithoutApplicationIdentifierIsInvalidCard() throws Exception {
		// with the status word, as for enrichSelectApplicationResponseApdu: the lifecycle status, but no application identifier
		byte[] fileManagementData = new ApplicationRelatedDataBuilder()
				.withLifecycleStatus(0x00)
				.buildFileManagementData();
		byte[] response = ResponseAPDU.newBuilder()
				.withData(fileManagementData)
				.withStatusWord(0x9000)
				.build()
				.getBytes();

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response));

		assertEquals("Missing or malformed application identifier in the select application response", e.getMessage());
		assertNull(card.getSerial());
	}

	@Test
	public void testApplicationIdentifierOfSevenBytesIsInvalidCard() throws Exception {
		// with the status word, as for enrichSelectApplicationResponseApdu: the RID, the application and the version, but not the participant and the
		// serial
		byte[] fileManagementData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(Arrays.copyOf(APPLICATION_IDENTIFIER, 7))
				.buildFileManagementData();
		byte[] response = ResponseAPDU.newBuilder()
				.withData(fileManagementData)
				.withStatusWord(0x9000)
				.build()
				.getBytes();

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response));

		assertEquals("Missing or malformed application identifier in the select application response", e.getMessage());
		assertNull(card.getSerial());
	}

	@Test
	public void testFileManagementDataShorterThanItsLengthIsInvalidCard() throws Exception {
		// with the status word, as for enrichSelectApplicationResponseApdu: a length of 41 bytes, and nothing after it
		byte[] response = ByteArrayHexStringConverter.hexStringToByteArray("6429" + "9000");

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response));

		assertEquals("Malformed select application response", e.getMessage());
		assertNull(card.getSerial());
	}

	@Test
	public void testFileManagementDataWithOverflowingLengthIsInvalidCard() throws Exception {
		// with the status word, as for enrichSelectApplicationResponseApdu: a length of four bytes (84), 80000000, which no response can have
		String applicationIdentifier = ByteArrayHexStringConverter.toHexString(APPLICATION_IDENTIFIER);
		byte[] response = ByteArrayHexStringConverter.hexStringToByteArray("648480000000" + "6E124F10" + applicationIdentifier + "9000");

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response));

		assertEquals("Malformed select application response", e.getMessage());
		assertNull(card.getSerial());
	}

	@Test
	public void testApplicationIdentifierWithOverflowingLengthIsInvalidCard() throws Exception {
		// with the status word, as for enrichSelectApplicationResponseApdu: the application identifier has a length of four bytes (84), 80000000
		byte[] response = ByteArrayHexStringConverter.hexStringToByteArray("64086E064F84800000009000");

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response));

		assertEquals("Missing or malformed application identifier in the select application response", e.getMessage());
		assertNull(card.getSerial());
	}

	@Test
	public void testResponseWhichIsNotWellFormedIsInvalidCard() throws Exception {
		// with the status word, as for enrichSelectApplicationResponseApdu: a data object (01), and then a tag (05) without a length
		byte[] response = ByteArrayHexStringConverter.hexStringToByteArray("01020304059000");

		Mts7Card card = new Mts7Card();
		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response));

		assertEquals("Malformed select application response", e.getMessage());
		assertNull(card.getSerial());
	}

	@Test
	public void testEmptySelectApplicationResponseIsReaderProblem() throws Exception {
		// the card need not return the application-related data (MTS7 section 4.1.1)
		byte[] response = ByteArrayHexStringConverter.hexStringToByteArray("9000");

		Mts7Card card = new Mts7Card();
		assertThrows(InsufficientCardCommandsException.class, () -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response));

		assertNull(card.getSerial());
	}

	@Test
	public void testSelectApplicationResponseOfPaddingFFIsReaderProblem() throws Exception {
		// the card need not return the application-related data (MTS7 section 4.1.1), only padding (ISO/IEC 7816-4 section 5.2.2)
		byte[] response = ByteArrayHexStringConverter.hexStringToByteArray("FFFFFFFFFF9000");

		Mts7Card card = new Mts7Card();
		assertThrows(InsufficientCardCommandsException.class, () -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response));

		assertNull(card.getSerial());
	}

	@Test
	public void testSelectApplicationResponseOfPadding00IsReaderProblem() throws Exception {
		// the card need not return the application-related data (MTS7 section 4.1.1), only padding (ISO/IEC 7816-4 section 5.2.2)
		byte[] response = ByteArrayHexStringConverter.hexStringToByteArray("00009000");

		Mts7Card card = new Mts7Card();
		assertThrows(InsufficientCardCommandsException.class, () -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response));

		assertNull(card.getSerial());
	}

	@Test
	public void testSelectApplicationResponseWithAnotherTemplateIsReaderProblem() throws Exception {
		// the card need not return the application-related data (MTS7 section 4.1.1), but another template (6F)
		byte[] response = ByteArrayHexStringConverter.hexStringToByteArray("6F038401009000");

		Mts7Card card = new Mts7Card();
		assertThrows(InsufficientCardCommandsException.class, () -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response));

		assertNull(card.getSerial());
	}

	@Test
	public void testMissingSelectApplicationResponsePayloadIsReaderProblem() {
		assertThrows(InsufficientCardCommandsException.class, () -> new Mts7CardEnricher().enrichSelectApplicationResponsePayload(new Mts7Card(), null));
	}

	@Test
	public void testSelectApplicationResponseOfOneByteIsReaderProblem() {
		// shorter than a status word
		assertThrows(MalformedCardResponseException.class,
				() -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(new Mts7Card(), new byte[] { (byte) 0x90 }));
	}

	@Test
	public void testMissingSelectApplicationResponseIsReaderProblem() {
		assertThrows(MalformedCardResponseException.class, () -> new Mts7CardEnricher().enrichSelectApplicationResponseApdu(new Mts7Card(), null));
	}

	@Test
	public void testApplicationRelatedDataWithoutFileManagementTemplate() throws Exception {
		byte[] applicationRelatedData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.build();
		byte[] response = ResponseAPDU.newBuilder()
				.withData(applicationRelatedData)
				.withStatusWord(0x9000)
				.build()
				.getBytes();

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card, response);

		assertNotNull(card.getSerial());
	}

	@Test
	public void testApplicationRelatedDataFromGetDataAfterEmptySelectApplicationResponse() throws Exception {
		// the select application response does not have it, so it was retrieved with GET DATA
		byte[] select = new byte[0];
		byte[] applicationRelatedData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.build();

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, select, applicationRelatedData);

		assertNotNull(card.getSerial());
	}

	@Test
	public void testApplicationRelatedDataFromGetDataAfterPadding() throws Exception {
		// the select application response does not have it, so it was retrieved with GET DATA
		byte[] select = ByteArrayHexStringConverter.hexStringToByteArray("FFFF");
		byte[] applicationRelatedData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.build();

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, select, applicationRelatedData);

		assertNotNull(card.getSerial());
	}

	@Test
	public void testApplicationRelatedDataFromGetDataAfterAnotherTemplate() throws Exception {
		// the select application response does not have it, so it was retrieved with GET DATA
		byte[] select = ByteArrayHexStringConverter.hexStringToByteArray("6F03840100");
		byte[] applicationRelatedData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.build();

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, select, applicationRelatedData);

		assertNotNull(card.getSerial());
	}

	@Test
	public void testApplicationRelatedDataFromGetDataAfterMalformedSelectApplicationResponse() throws Exception {
		// the select application response does not have it, so it was retrieved with GET DATA: an empty File Management Data, and a tag without a length
		byte[] select = ByteArrayHexStringConverter.hexStringToByteArray("640080");
		byte[] applicationRelatedData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.build();

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, select, applicationRelatedData);

		assertNotNull(card.getSerial());
	}

	@Test
	public void testApplicationRelatedDataFromGetDataWithoutApplicationIdentifierIsInvalidCard() {
		// what GET DATA returns is the card's
		byte[] withoutApplicationIdentifier = new ApplicationRelatedDataBuilder()
				.withLifecycleStatus(0x00)
				.build();

		assertThrows(InvalidCardMts7Exception.class, () -> new Mts7CardEnricher().enrich(new Mts7Card(), new byte[0], withoutApplicationIdentifier));
	}

	@Test
	public void testEmptyApplicationRelatedDataFromGetDataIsInvalidCard() {
		// what GET DATA returns is the card's
		assertThrows(InvalidCardMts7Exception.class, () -> new Mts7CardEnricher().enrich(new Mts7Card(), new byte[0], new byte[0]));
	}

	@Test
	public void testPaddingFFBeforeTheApplicationRelatedData() throws Exception {
		// '00' or 'FF' before, between and after data objects (ISO/IEC 7816-4 section 5.2.2), as a reader which looks for the application-related data in
		// the select application response skips them; otherwise a card could make it look as if the reader did not retrieve it
		String applicationIdentifier = "4F10" + ByteArrayHexStringConverter.toHexString(APPLICATION_IDENTIFIER);
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("FF6E12" + applicationIdentifier);

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, data, null);

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
		assertEquals(0x000A, card.getParticipantIdentifier());
	}

	@Test
	public void testPadding00BeforeTheApplicationRelatedData() throws Exception {
		// '00' or 'FF' before, between and after data objects (ISO/IEC 7816-4 section 5.2.2), as a reader which looks for the application-related data in
		// the select application response skips them; otherwise a card could make it look as if the reader did not retrieve it
		String applicationIdentifier = "4F10" + ByteArrayHexStringConverter.toHexString(APPLICATION_IDENTIFIER);
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("006E12" + applicationIdentifier);

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, data, null);

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
		assertEquals(0x000A, card.getParticipantIdentifier());
	}

	@Test
	public void testPaddingAroundTheApplicationRelatedData() throws Exception {
		// '00' or 'FF' before, between and after data objects (ISO/IEC 7816-4 section 5.2.2), as a reader which looks for the application-related data in
		// the select application response skips them; otherwise a card could make it look as if the reader did not retrieve it
		String applicationIdentifier = "4F10" + ByteArrayHexStringConverter.toHexString(APPLICATION_IDENTIFIER);
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("FFFF6E12" + applicationIdentifier + "FF");

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, data, null);

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
		assertEquals(0x000A, card.getParticipantIdentifier());
	}

	@Test
	public void testPaddingInTheFileManagementData() throws Exception {
		// '00' or 'FF' before, between and after data objects (ISO/IEC 7816-4 section 5.2.2), as a reader which looks for the application-related data in
		// the select application response skips them; otherwise a card could make it look as if the reader did not retrieve it
		String applicationIdentifier = "4F10" + ByteArrayHexStringConverter.toHexString(APPLICATION_IDENTIFIER);
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("6416FF6E12" + applicationIdentifier + "FF");

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, data, null);

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
		assertEquals(0x000A, card.getParticipantIdentifier());
	}

	@Test
	public void testPaddingInTheApplicationRelatedData() throws Exception {
		// '00' or 'FF' before, between and after data objects (ISO/IEC 7816-4 section 5.2.2), as a reader which looks for the application-related data in
		// the select application response skips them; otherwise a card could make it look as if the reader did not retrieve it
		String applicationIdentifier = "4F10" + ByteArrayHexStringConverter.toHexString(APPLICATION_IDENTIFIER);
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("6E14FF" + applicationIdentifier + "00");

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, data, null);

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
		assertEquals(0x000A, card.getParticipantIdentifier());
	}

	@Test
	public void testPaddingInTheApplicationRelatedDataInTheFileManagementData() throws Exception {
		// '00' or 'FF' before, between and after data objects (ISO/IEC 7816-4 section 5.2.2), as a reader which looks for the application-related data in
		// the select application response skips them; otherwise a card could make it look as if the reader did not retrieve it
		String applicationIdentifier = "4F10" + ByteArrayHexStringConverter.toHexString(APPLICATION_IDENTIFIER);
		byte[] data = ByteArrayHexStringConverter.hexStringToByteArray("64166E13FF" + applicationIdentifier + "FF");

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, data, null);

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
		assertEquals(0x000A, card.getParticipantIdentifier());
	}

	@Test
	public void testRuntimeExceptionInTheSelectApplicationResponseIsBug() throws Exception {
		byte[] fileManagementData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.withSignatureCounter(0x24)
				.withLifecycleStatus(0x00)
				.withExtendedLengthInformation(0x0105, 0x0102)
				.buildFileManagementData();
		byte[] response = ResponseAPDU.newBuilder()
				.withData(fileManagementData)
				.withStatusWord(0x9000)
				.build()
				.getBytes();

		assertThrows(ArrayIndexOutOfBoundsException.class, () -> failingEnricher.enrichSelectApplicationResponseApdu(new Mts7Card(), response));
	}

	@Test
	public void testRuntimeExceptionWhenGetDataCouldMakeUpForTheSelectApplicationResponseIsBug() throws Exception {
		// not even when GET DATA of the application-related data could make up for the select application response
		byte[] fileManagementData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.buildFileManagementData();
		byte[] applicationRelatedData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.build();

		assertThrows(ArrayIndexOutOfBoundsException.class, () -> failingEnricher.enrich(new Mts7Card(), fileManagementData, applicationRelatedData));
	}

	@Test
	public void testRuntimeExceptionWhenCheckingAnIncompleteCardIsBug() throws Exception {
		// not even when GET DATA of the application-related data could make up for the select application response
		byte[] applicationRelatedData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.build();

		assertThrows(ArrayIndexOutOfBoundsException.class, () -> failingEnricher.checkIncomplete(applicationRelatedData, null, true));
	}

	@Test
	public void testMalformedFileManagementTemplateIsInvalidCard() throws Exception {
		// the application-related data in it is longer than the File Management Data, which is a problem of the card
		byte[] select = ByteArrayHexStringConverter.hexStringToByteArray("64026E05");

		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class, () -> new Mts7CardEnricher().enrich(new Mts7Card(), select, null));

		assertEquals("Malformed select application response", e.getMessage());
	}

	@Test
	public void testMalformedFileManagementTemplateWhichGetDataMakesUpFor() throws Exception {
		// the application-related data in it is longer than the File Management Data, which GET DATA makes up for
		byte[] select = ByteArrayHexStringConverter.hexStringToByteArray("64026E05");
		byte[] applicationRelatedData = new ApplicationRelatedDataBuilder()
				.withApplicationIdentifier(APPLICATION_IDENTIFIER)
				.build();

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, select, applicationRelatedData);

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
	}

	@Test
	public void testMalformedDataAfterTheApplicationIdentifierIsIgnored() throws Exception {
		// only the application identifier is required: an overflowing length in the extended length information which follows it is ignored
		String applicationIdentifier = ByteArrayHexStringConverter.toHexString(APPLICATION_IDENTIFIER);

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrichSelectApplicationResponseApdu(card,
				ByteArrayHexStringConverter.hexStringToByteArray("641B6E19" + "4F10" + applicationIdentifier + "7F668480000000" + "9000"));

		assertEquals("0000175F96B61D", ByteArrayHexStringConverter.toHexString(card.getSerial()));
		assertEquals(0x000A, card.getParticipantIdentifier());
		assertNull(card.getLifecycleStatus());
	}

	@Test
	public void testEmptyAndOverflowingNumberPayloadsAreIgnored() throws Exception {
		String aid = "4F10" + ByteArrayHexStringConverter.toHexString(APPLICATION_IDENTIFIER);

		// empty signature counter (93 00) and overflowing extended length command value (02 04 FF FF FF FF) followed by valid response length (02 02 01 02)
		String ssd = "7A029300";
		String eli = "7F660A0204FFFFFFFF02020102";
		String ardContent = aid + ssd + eli;
		byte[] ard = ByteArrayHexStringConverter.hexStringToByteArray("6E" + String.format("%02X", ardContent.length() / 2) + ardContent);

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, ard, null);

		assertNull(card.getSignatureCounter());
		assertEquals(-1, card.getMaximumCommandApduLength());
		assertEquals(0x0102, card.getMaximumResponseApduLength());
	}

	@Test
	public void testFirstExtendedLengthInformationCounts() throws Exception {
		// Of a card with more than one, each length comes from the first which has it, as the reader decides whether to send an extended Le by it. Each is
		// the maximum length of a command APDU and then of a response APDU: 261 and 258, 1029 and 1026, and 256 alone.
		String aid = "4F10" + ByteArrayHexStringConverter.toHexString(APPLICATION_IDENTIFIER);
		String shortLengths = "7F66080202010502020102";
		String extendedLengths = "7F66080202040502020402";
		String commandLengthOnly = "7F660402020100";

		Mts7Card card = enrich(tlv("6E", aid + shortLengths + extendedLengths));
		assertEquals(0x0105, card.getMaximumCommandApduLength());
		assertEquals(0x0102, card.getMaximumResponseApduLength());

		card = enrich(tlv("6E", aid + commandLengthOnly + extendedLengths));
		assertEquals(0x0100, card.getMaximumCommandApduLength());
		assertEquals(0x0402, card.getMaximumResponseApduLength());

		// in two application-related data objects, in the File Management Data or as such
		card = enrich(tlv("64", tlv("6E", aid + shortLengths) + tlv("6E", aid + extendedLengths)));
		assertEquals(0x0102, card.getMaximumResponseApduLength());

		card = enrich(tlv("6E", aid) + tlv("6E", aid + extendedLengths) + tlv("6E", aid + shortLengths));
		assertEquals(0x0402, card.getMaximumResponseApduLength());
	}

	private static Mts7Card enrich(String payload) throws Exception {
		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, ByteArrayHexStringConverter.hexStringToByteArray(payload), null);
		return card;
	}

	private static String tlv(String tag, String value) {
		return tag + String.format("%02X", value.length() / 2) + value;
	}

	@Test
	public void testOverflowingSignatureCounterIsIgnored() throws Exception {
		String aid = "4F10" + ByteArrayHexStringConverter.toHexString(APPLICATION_IDENTIFIER);

		// 5-byte signature counter exceeding Integer.MAX_VALUE
		String ssd = "7A0793050100000000";
		String ardContent = aid + ssd;
		byte[] ard = ByteArrayHexStringConverter.hexStringToByteArray("6E" + String.format("%02X", ardContent.length() / 2) + ardContent);

		Mts7Card card = new Mts7Card();
		new Mts7CardEnricher().enrich(card, ard, null);

		assertNull(card.getSignatureCounter());
	}

}
