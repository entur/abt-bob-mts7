package no.entur.abt.bob.mts7.reader;

import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThatRead;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloads;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory;
import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.core.VerifyKeyPairMts7CardFactory;
import no.entur.abt.bob.mts7.reader.processor.Mts7Processor;
import no.entur.abt.bob.mts7.reader.processor.VerifyKeyPairMts7ProcessorFactory;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;
import no.entur.abt.bob.mts7.test.SimulatedCard;
import no.entur.abt.bob.mts7.test.apdu.Mts7Commands;
import no.entur.abt.bob.mts7.test.record.CardRecording;
import no.entur.abt.bob.mts7.test.record.CardRecordingFactory;
import no.entur.abt.bob.mts7.test.record.RecordedResponses;
import no.entur.abt.bob.mts7.test.record.TransceiveInvocation;
import no.entur.abt.bob.mts7.test.util.MockRandomFactory;
import java.security.SecureRandom;

import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;

/**
 * The reader sends GET NEXT DATA with a short Le, and reads the rest of a longer response using response chaining, which every card supports (MTS7 section
 * 2.1). Extended length support is optional for the PICC (MTS7 section 3.1.4), and for the reader, so it sends an extended Le, which saves GET RESPONSE round
 * trips, only if the reader says that it supports it, and the card says, in its application-related data, that it returns responses which are longer than
 * those to a short Le. A PICC which says so, but rejects the command with 6700 (wrong length), gets it again with a short Le.
 * <p>
 * The cards seen so far are simulated from recordings (see {@linkplain CardRecordingIntegrationTest}): their select application response, their MTB, which
 * they return in parts of at most 256 bytes, and their signature of the recorded challenge. The other cases are emulated cards.
 */

public class ApduLengthTest extends AbstractExecutorTest {

	// what a reader selects: the 6 bytes of the RID and the application (MTS7 section 4.1.1)
	private static final byte[] SELECTED_APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A00000078101");

	// select application with Le, as the reader sends it, so that the card can return its File Management Data
	private static final byte[] SELECT_BOB_COMMAND = Mts7Commands.newSelectBuilder(SELECTED_APPLICATION_IDENTIFIER)
			.withNe(256)
			.build()
			.getBytes();

	private static final byte[] GET_APPLICATION_RELATED_DATA_COMMAND = Mts7Commands.newGetDataBuilder(0x6E)
			.withNe(256)
			.build()
			.getBytes();

	private static final byte[] GET_NEXT_DATA_EXTENDED_LENGTH = Mts7Commands.newGetNextDataBuilder(0x7F21)
			.withNe(65536)
			.build()
			.getBytes();

	private static final byte[] GET_NEXT_DATA_SHORT_LENGTH = Mts7Commands.newGetNextDataBuilder(0x7F21)
			.withNe(256)
			.build()
			.getBytes();

	private static final byte[] GET_RESPONSE_EXTENDED_LENGTH = Mts7Commands.newGetResponseBuilder()
			.withNe(65536)
			.build()
			.getBytes();

	private static final byte[] GET_RESPONSE_SHORT_LENGTH = Mts7Commands.newGetResponseBuilder()
			.withNe(256)
			.build()
			.getBytes();

	private static final byte[] REFERENCED_DATA_NOT_FOUND = { 0x6A, (byte) 0x88 };

	// says that its responses are at most 258 bytes, accepts an extended Le, and returns its MTB (258 bytes) in parts of at most 256. The recording has the MTB
	// in a single response, as javax.smartcardio, which it was recorded with, got the rest with GET RESPONSE itself.
	private static CardRecording participant10;

	// says that its responses are at most 256 bytes, rejects an extended Le with 6700, and returns the MTB (232 bytes) in a single response to a short Le
	private static CardRecording participant36;

	// says that its responses are at most 256 bytes, rejects an extended Le with 6700, and returns the MTB (242 bytes, without a not-before date) in a single
	// response to a short Le. The recording has the responses as the card sent them (as the JDK does not ask for the rest of a response itself, see
	// ExternalReaderCardFactory).
	private static CardRecording participant71;

	// the issuers of the emulated cards: one which signs with ES256, and one which signs with RS256, which makes for a long MTB
	private static EmulatedMts7CardIssuer issuer;
	private static EmulatedMts7CardIssuer rsaIssuer;

	@BeforeAll
	public static void createIssuers() {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		rsaIssuer = EmulatedMts7CardIssuer.rsa(11, "11:1");
	}

	@BeforeAll
	public static void readRecordings() throws Exception {
		CardRecordingFactory factory = new CardRecordingFactory();

		participant10 = factory.read("/recordings/participant-10-0000175F96B61D.json");
		participant36 = factory.read("/recordings/participant-36-000114C5C31EBB.json");
		participant71 = factory.read("/recordings/participant-71-00F165B70E6CB3.json");
	}

	// the whole response to a command of the recording, also if the card returned it in parts (61xx and GET RESPONSE)
	private static byte[] getResponse(CardRecording recording, int index) {
		return RecordedResponses.completeExchanges(recording).get(index).getResponse();
	}

	private Mts7ApduExchanges read(Mts7Exchange card, Random random) throws Exception {
		return new Mts7ApduExchangesFactory(random).createCard(card, null);
	}

	private Mts7ApduExchanges readWithProcessor(Mts7Exchange card, Random random) throws Exception {
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();
		try {
			return new ProcessorMts7ApduExchangesFactory(random).create(card, processor, null);
		} finally {
			processor.close();
		}
	}

	private static Random random() {
		return MockRandomFactory.newInstance(new byte[32]);
	}

	/**
	 * Check that the commands between select and internal authenticate are as expected, and that the MTB is read in full from the recorded exchanges.
	 */

	private static void assertRead(List<byte[]> commands, Mts7ApduExchanges exchanges, byte[] mtb, byte[]... expectedCommands) throws Exception {
		// select, the expected commands, internal authenticate
		assertEquals(expectedCommands.length + 2, commands.size());
		for (int i = 0; i < expectedCommands.length; i++) {
			assertArrayEquals(expectedCommands[i], commands.get(i + 1), "command " + (i + 1));
		}
		assertEquals(0x88, commands.get(commands.size() - 1)[1] & 0xFF);

		assertEquals(commands.size(), exchanges.getExchanges().size());
		assertArrayEquals(mtb, new Mts7ApduPayloadsFactory().createCard(exchanges).getGetDataOutput());
	}

	/**
	 * Read the recorded card with both the plain and the processor based reader, on a reader which supports extended length, and check that the MTB is read and
	 * that the private key of the card is verified. With the recorded random value, the challenge of internal authenticate is as recorded, so that the
	 * recorded signature is of it.
	 *
	 * @param recording        the recording
	 * @param extendedLength   whether the card accepts an extended Le
	 * @param expectedCommands the commands between select application and internal authenticate
	 */

	private void assertRecordedCardRead(CardRecording recording, boolean extendedLength, byte[]... expectedCommands) throws Exception {
		byte[] mtb = RecordedResponses.mobileTicketBundle(recording);

		SimulatedCard card = new SimulatedCard(recording, extendedLength, 256, mtb);
		Mts7ApduExchanges exchanges = read(Mts7Exchange.withExtendedLength(new DefaultMts7Card(card), true),
				MockRandomFactory.newInstance(recording.getRandomValue()));
		assertRead(card.getCommands(), exchanges, mtb, expectedCommands);
		assertVerifiedPrivateKey(exchanges);

		SimulatedCard processorCard = new SimulatedCard(recording, extendedLength, 256, mtb);
		Mts7ApduExchanges processorExchanges = readWithProcessor(Mts7Exchange.withExtendedLength(new DefaultMts7Card(processorCard), true),
				MockRandomFactory.newInstance(recording.getRandomValue()));
		assertRead(processorCard.getCommands(), processorExchanges, mtb, expectedCommands);
		assertVerifiedPrivateKey(processorExchanges);
	}

	private static void assertVerifiedPrivateKey(Mts7ApduExchanges exchanges) throws Exception {
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(exchanges);

		assertThat(new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).create(payloads)).hasVerifiedKeyPair();
	}

	@Test
	public void testParticipant10Card() throws Exception {
		// The card says that its responses are at most 258 bytes, so a short Le, also on a reader which supports extended length: 256 bytes of the MTB, and
		// the rest with GET RESPONSE. An extended Le would take as many round trips, as the card returns no more to it.
		assertRecordedCardRead(participant10, true, GET_NEXT_DATA_SHORT_LENGTH, GET_RESPONSE_SHORT_LENGTH);
	}

	@Test
	public void testParticipant36Card() throws Exception {
		// The card says that its responses are at most 256 bytes, so a short Le, which the MTB fits in. An extended Le would be rejected, and cost a round
		// trip.
		assertRecordedCardRead(participant36, false, GET_NEXT_DATA_SHORT_LENGTH);
	}

	@Test
	public void testParticipant71Card() throws Exception {
		// The card says that its responses are at most 256 bytes, so a short Le, which the MTB fits in: 242 bytes, and no GET RESPONSE. (With a not-before
		// date, as the card had when it was first issued, it was 259 bytes: 256 and 61 03, and the 3 which were left to GET RESPONSE.) An extended Le would
		// be rejected, and cost a round trip.
		assertEquals(3, participant71.getTransceiveInvocations().size());
		assertEquals(242 + 2, getResponse(participant71, 1).length);
		assertEquals(242, RecordedResponses.mobileTicketBundle(participant71).length);

		assertRecordedCardRead(participant71, false, GET_NEXT_DATA_SHORT_LENGTH);
	}

	// The other cards are emulated cards, which say what they do by name. Each is read with the plain reader, and with the reader which gives a processor
	// what it reads.

	@Test
	public void testCardWithoutExtendedLengthSupportAndLongMtb() throws Exception {
		// The card does not support extended length, and says so: its responses are at most 258 bytes. So the reader asks with a short Le, and its MTB is
		// longer than the 256 bytes which that asks for, so the rest comes with response chaining. An RSA issuer makes for a long MTB.
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(256)
				.build();
		assertTrue(card.getResources().getMobileTicketBundle().length > 256);

		Mts7ApduExchanges exchanges = card.read();

		assertThat(card)
				.hasReceivedCommands(4)
				.hasReceivedCommand(0, SELECT_BOB_COMMAND)
				.hasReceivedCommand(1, GET_NEXT_DATA_SHORT_LENGTH)
				.hasReceivedCommand(2, GET_RESPONSE_SHORT_LENGTH);
		assertEquals(0x88, card.getCommands().get(3)[1] & 0xFF);

		// the MTB is read in full
		assertArrayEquals(card.getResources().getMobileTicketBundle(), new Mts7ApduPayloadsFactory().createCard(exchanges).getGetDataOutput());
	}

	@Test
	public void testCardWithoutExtendedLengthSupportAndLongMtbWithProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer)
				.withExtendedLength(false)
				.withMaximumResponseLength(256)
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();

		Mts7ApduExchanges exchanges = new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null);
		processor.close();

		assertThat(card)
				.hasReceivedCommands(4)
				.hasReceivedCommand(1, GET_NEXT_DATA_SHORT_LENGTH)
				.hasReceivedCommand(2, GET_RESPONSE_SHORT_LENGTH);

		assertArrayEquals(card.getResources().getMobileTicketBundle(), new Mts7ApduPayloadsFactory().createCard(exchanges).getGetDataOutput());
	}

	@Test
	public void testCardWhichRejectsShortLength() throws Exception {
		// A card need not support an extended Le, but one which rejects a short Le of 00 too cannot be read, and must not get to blame the reader for that.
		// This card says that it supports extended length, so it gets an extended Le first.
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.wrongLength())
				.build();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> card.read());

		// a card which rejects both extended and short length is not tried again
		assertArrayEquals(GET_NEXT_DATA_SHORT_LENGTH, e.getCommand());
		assertThat(card).hasReceivedCommands(3);
	}

	@Test
	public void testCardWhichRejectsShortLengthWithProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.wrongLength())
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class,
				() -> new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null));
		processor.close();

		assertArrayEquals(GET_NEXT_DATA_SHORT_LENGTH, e.getCommand());
		assertThat(card).hasReceivedCommands(3);
	}

	@Test
	public void testCardWithoutExtendedLengthWhichRejectsShortLength() throws Exception {
		// a card which says that it does not support extended length gets a short Le only
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withExtendedLength(false)
				.withGetMobileTicketBundle(mtb -> mtb.wrongLength())
				.build();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> card.read());

		assertArrayEquals(GET_NEXT_DATA_SHORT_LENGTH, e.getCommand());
		assertThat(card).hasReceivedCommands(2);
	}

	// when the reader sends an extended Le: only if both the reader and the card say that they support extended length

	@Test
	public void testCardWithExtendedLength() throws Exception {
		// the card says that its responses are up to 1026 bytes, so it gets an extended Le, and returns all of its MTB to it
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withMaximumResponseLength(1024)
				.build();

		Mts7ApduExchanges exchanges = card.read();

		assertThat(card)
				.hasReceivedCommands(3)
				.hasReceivedCommand(1, GET_NEXT_DATA_EXTENDED_LENGTH);
		assertVerifiedPrivateKey(exchanges);
	}

	@Test
	public void testCardWithExtendedLengthWithProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withMaximumResponseLength(1024)
				.build();

		Mts7ApduExchanges exchanges = readWithProcessor(card, random());

		assertThat(card)
				.hasReceivedCommands(3)
				.hasReceivedCommand(1, GET_NEXT_DATA_EXTENDED_LENGTH);
		assertVerifiedPrivateKey(exchanges);
	}

	@Test
	public void testCardWithExtendedLengthOnAReaderWithout() throws Exception {
		// the same card, on a reader which does not say that it supports extended length, which is the default for an exchange
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withMaximumResponseLength(1024)
				.build();

		Mts7ApduExchanges exchanges = read(card::transceive, random());

		assertThat(card)
				.hasReceivedCommands(3)
				.hasReceivedCommand(1, GET_NEXT_DATA_SHORT_LENGTH)
				.hasNotReceivedCommand(GET_NEXT_DATA_EXTENDED_LENGTH);
		assertVerifiedPrivateKey(exchanges);
	}

	@Test
	public void testCardWithExtendedLengthOnAReaderWithoutWithProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withMaximumResponseLength(1024)
				.build();

		Mts7ApduExchanges exchanges = readWithProcessor(Mts7Exchange.withExtendedLength(card, false), random());

		assertThat(card)
				.hasReceivedCommands(3)
				.hasReceivedCommand(1, GET_NEXT_DATA_SHORT_LENGTH);
		assertVerifiedPrivateKey(exchanges);
	}

	@Test
	public void testCardWithExtendedLengthAndResponsesOfShortLength() throws Exception {
		// The card accepts an extended Le, but says that its responses are at most 258 bytes, as the card of Samtrafiken does, so a short Le, which takes
		// as many round trips. Its MTB is longer than that, from an RSA issuer.
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(rsaIssuer)
				.asSamtrafikenCard()
				.build();

		Mts7ApduExchanges exchanges = card.read();

		assertThat(card)
				.hasReceivedCommands(4)
				.hasReceivedCommand(1, GET_NEXT_DATA_SHORT_LENGTH)
				.hasReceivedCommand(2, GET_RESPONSE_SHORT_LENGTH);
		assertVerifiedPrivateKey(exchanges);
	}

	@Test
	public void testCardWithExtendedLengthInTheApplicationRelatedDataOfGetData() throws Exception {
		// the select application response does not have the application-related data, so what the card says is in the response to GET DATA of it
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withMaximumResponseLength(1024)
				.withSelectApplication(select -> select.empty())
				.build();

		Mts7ApduExchanges exchanges = card.read();

		assertThat(card)
				.hasReceivedCommands(4)
				.hasReceivedCommand(1, GET_APPLICATION_RELATED_DATA_COMMAND)
				.hasReceivedCommand(2, GET_NEXT_DATA_EXTENDED_LENGTH);
		assertVerifiedPrivateKey(exchanges);
	}

	@Test
	public void testCardWithExtendedLengthInTheApplicationRelatedDataOfGetDataWithProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withMaximumResponseLength(1024)
				.withSelectApplication(select -> select.empty())
				.build();

		Mts7ApduExchanges exchanges = readWithProcessor(card, random());

		assertThat(card)
				.hasReceivedCommands(4)
				.hasReceivedCommand(1, GET_APPLICATION_RELATED_DATA_COMMAND)
				.hasReceivedCommand(2, GET_NEXT_DATA_EXTENDED_LENGTH);
		assertVerifiedPrivateKey(exchanges);
	}

	@Test
	public void testCardWithoutExtendedLengthInformation() throws Exception {
		// the card supports extended length, but its application-related data does not say how long its responses are, so a short Le
		EmulatedMts7CardResources resources = EmulatedMts7CardResources.newBuilder(issuer)
				.withMaximumResponseLength(1024)
				.build();
		byte[] applicationRelatedData = resources.getApplicationRelatedData();
		// without the extended length information, which is last (11 bytes), in an application-related data object (6E) which is that much shorter
		byte[] withoutExtendedLengthInformation = EmulatedMts7CardResources.tlv(0x6E,
				Arrays.copyOfRange(applicationRelatedData, 2, applicationRelatedData.length - 11));
		byte[] response = withStatusWord(EmulatedMts7CardResources.tlv(0x64, withoutExtendedLengthInformation), 0x90, 0x00);
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources)
				.withSelectApplication(select -> select.response(response))
				.build();

		Mts7ApduExchanges exchanges = card.read();

		assertThat(card)
				.hasReceivedCommands(3)
				.hasReceivedCommand(1, GET_NEXT_DATA_SHORT_LENGTH);
		assertVerifiedPrivateKey(exchanges);
	}

	@Test
	public void testCardWithoutApplicationRelatedData() throws Exception {
		// the card says nothing, as neither its select application response nor its response to GET DATA of the application-related data has any data, so
		// a short Le
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withMaximumResponseLength(1024)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.response(new byte[] { (byte) 0x90, 0x00 }))
				.build();

		card.read();

		assertThat(card)
				.hasReceivedCommands(4)
				.hasReceivedCommand(1, GET_APPLICATION_RELATED_DATA_COMMAND)
				.hasReceivedCommand(2, GET_NEXT_DATA_SHORT_LENGTH);
	}

	@Test
	public void testCardWhichSaysThatItSupportsExtendedLengthButRejectsIt() throws Exception {
		// the card says that its responses are up to 1026 bytes, but rejects an extended Le, so it gets a short one
		EmulatedMts7CardResources resources = EmulatedMts7CardResources.newBuilder(issuer)
				.withExtendedLength(false)
				.build();
		byte[] applicationRelatedData = resources.getApplicationRelatedData();
		// the maximum length of a response APDU is the last two bytes: 258 (0102), and 1026 (0402) instead
		assertEquals("0102", ByteArrayHexStringConverter.toHexString(applicationRelatedData, applicationRelatedData.length - 2, 2));
		applicationRelatedData[applicationRelatedData.length - 2] = 0x04;
		byte[] response = withStatusWord(EmulatedMts7CardResources.tlv(0x64, applicationRelatedData), 0x90, 0x00);
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources)
				.withSelectApplication(select -> select.response(response))
				.build();

		Mts7ApduExchanges exchanges = card.read();

		assertThat(card)
				.hasReceivedCommands(4)
				.hasReceivedCommand(1, GET_NEXT_DATA_EXTENDED_LENGTH)
				.hasReceivedCommand(2, GET_NEXT_DATA_SHORT_LENGTH);
		assertVerifiedPrivateKey(exchanges);
	}

	@Test
	public void testCardWithoutMtb() throws Exception {
		// 6A88 (referenced data not found): other errors than wrong length are not a reason to try short length
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.statusWord(0x6A88))
				.build();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> card.read());

		assertArrayEquals(GET_NEXT_DATA_EXTENDED_LENGTH, e.getCommand());
		assertThat(card).hasReceivedCommands(2);
	}

	@Test
	public void testCardWithoutMtbWithProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.statusWord(0x6A88))
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class,
				() -> new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null));
		processor.close();

		assertArrayEquals(GET_NEXT_DATA_EXTENDED_LENGTH, e.getCommand());
		assertThat(card).hasReceivedCommands(2);
	}

	// the application-related data (6E), which a card need not return in its select application response (MTS7 section 4.1.1)

	@Test
	public void testCardWithoutFileManagementData() throws Exception {
		// nothing but success to select application: the reader asks for the application-related data with GET DATA
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(10)
				.withSelectApplication(select -> select.empty())
				.build();

		Mts7ApduExchanges exchanges = card.read();

		assertThat(card).hasReceivedCommand(1, GET_APPLICATION_RELATED_DATA_COMMAND);

		Mts7Card verified = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).create(exchanges);
		assertThat(verified).hasVerifiedKeyPair();
		assertEquals(10, verified.getParticipantIdentifier());
	}

	@Test
	public void testCardWithoutFileManagementDataWithProcessor() throws Exception {
		// the processor gets the application-related data before the MTB
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(10)
				.withSelectApplication(select -> select.empty())
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();
		processor.start();

		new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null);
		Mts7Card verified = processor.waitForVerify(0);
		processor.close();

		assertThat(card).hasReceivedCommand(1, GET_APPLICATION_RELATED_DATA_COMMAND);
		assertThat(verified).hasVerifiedKeyPair();
		assertEquals(10, verified.getParticipantIdentifier());
	}

	@Test
	public void testCardWithFileControlInformationWithoutApplicationRelatedData() throws Exception {
		// a File Control Information template, which is a valid select application response, but does not have the application-related data
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(10)
				.withSelectApplication(select -> select.response(new byte[] { 0x6F, 0x03, (byte) 0x84, 0x01, 0x00, (byte) 0x90, 0x00 }))
				.build();

		Mts7ApduExchanges exchanges = card.read();

		assertThat(card).hasReceivedCommand(1, GET_APPLICATION_RELATED_DATA_COMMAND);

		Mts7Card verified = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).create(exchanges);
		assertThat(verified).hasVerifiedKeyPair();
		assertEquals(10, verified.getParticipantIdentifier());
	}

	@Test
	public void testCardWithFileControlInformationWithoutApplicationRelatedDataWithProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(10)
				.withSelectApplication(select -> select.response(new byte[] { 0x6F, 0x03, (byte) 0x84, 0x01, 0x00, (byte) 0x90, 0x00 }))
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();
		processor.start();

		new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null);
		Mts7Card verified = processor.waitForVerify(0);
		processor.close();

		assertThat(card).hasReceivedCommand(1, GET_APPLICATION_RELATED_DATA_COMMAND);
		assertThat(verified).hasVerifiedKeyPair();
		assertEquals(10, verified.getParticipantIdentifier());
	}

	@Test
	public void testCardWithFileManagementDataIsNotAskedForIt() throws Exception {
		// the card returns the application-related data in its select application response, so the reader does not ask for it
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

		card.read();

		assertThat(card).hasNotReceivedCommand(GET_APPLICATION_RELATED_DATA_COMMAND);
	}

	@Test
	public void testPaddingBeforeTheApplicationRelatedData() throws Exception {
		// 'FF' is padding (ISO/IEC 7816-4 section 5.2.2), so the select application response has the application-related data, and the reader does not
		// retrieve it with GET DATA, which this card would reject
		EmulatedMts7CardResources resources = EmulatedMts7CardResources.newBuilder(issuer)
				.withParticipantId(10)
				.build();
		byte[] fileManagementData = EmulatedMts7CardResources.tlv(0x64, resources.getApplicationRelatedData());
		byte[] padded = new byte[1 + fileManagementData.length + 2];
		padded[0] = (byte) 0xFF;
		System.arraycopy(fileManagementData, 0, padded, 1, fileManagementData.length);
		padded[padded.length - 2] = (byte) 0x90;

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(resources)
				.withSelectApplication(select -> select.response(padded))
				.withGetApplicationRelatedData(data -> data.wrongLength())
				.build();

		Mts7ApduExchanges exchanges = card.read();

		// select application, get next data and internal authenticate
		assertThat(card).hasReceivedCommands(3);

		Mts7Card verified = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).create(exchanges);
		assertThat(verified).hasVerifiedKeyPair();
		assertEquals(10, verified.getParticipantIdentifier());
	}

	// responses which are not as they should be

	@Test
	public void testResponseWithoutStatusWordIsCardProblem() throws Exception {
		// a single byte: read from the card as it is, so it came from the card, which a card which is not valid can send
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.withoutStatusWord())
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> card.read());
	}

	@Test
	public void testResponseWithoutStatusWordIsCardProblemWithProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.withoutStatusWord())
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();

		assertThrows(UnexpectedCardResponseException.class, () -> new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null));
		processor.close();
	}

	@Test
	public void testSelectApplicationResponseFromThePlatformWithoutStatusWordIsCardProblem() throws Exception {
		// The platform has selected the application, and passes the response on. One which is shorter than a status word came from the card, which then has
		// not selected the application, as when the reader selects it itself.
		for (byte[] response : new byte[][] { {}, { (byte) 0x90 } }) {
			EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();

			UnableToSelectApplicationException e = assertThrows(UnableToSelectApplicationException.class,
					() -> new Mts7ApduExchangesFactory(new SecureRandom()).createCard(card, response));

			assertArrayEquals(SELECT_BOB_COMMAND, e.getCommand());
			assertArrayEquals(response, e.getResponse());
			// not selected again
			assertThat(card).hasReceivedCommands(0);
		}
	}

	@Test
	public void testSelectApplicationResponseFromThePlatformWithoutStatusWordIsCardProblemWithProcessor() throws Exception {
		for (byte[] response : new byte[][] { {}, { (byte) 0x90 } }) {
			EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
			Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();

			UnableToSelectApplicationException e = assertThrows(UnableToSelectApplicationException.class,
					() -> new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, response));
			processor.close();

			assertArrayEquals(SELECT_BOB_COMMAND, e.getCommand());
			assertArrayEquals(response, e.getResponse());
			assertThat(card).hasReceivedCommands(0);
		}
	}

	// a card which returns its select application response and its signature in parts of 16 bytes, as every response may be (MTS7 section 2.1)

	@Test
	public void testCardWhichReturnsEveryResponseInParts() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(10)
				.withSelectApplication(select -> select.inParts(16))
				.withInternalAuthenticate(authenticate -> authenticate.inParts(16))
				.build();

		Mts7ApduExchanges exchanges = card.read();

		// select application in three parts, get next data, and the signature in four
		assertThat(card).hasReceivedCommands(8);

		Mts7Card verified = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).create(exchanges);
		assertThat(verified).hasVerifiedKeyPair();
		assertEquals(10, verified.getParticipantIdentifier());
	}

	@Test
	public void testCardWhichReturnsEveryResponseInPartsWithProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(10)
				.withSelectApplication(select -> select.inParts(16))
				.withInternalAuthenticate(authenticate -> authenticate.inParts(16))
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();
		processor.start();

		new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null);
		Mts7Card verified = processor.waitForVerify(0);
		processor.close();

		assertThat(card).hasReceivedCommands(8);
		assertThat(verified).hasVerifiedKeyPair();
		assertEquals(10, verified.getParticipantIdentifier());
	}

	@Test
	public void testCardWhichReturnsEveryResponseInPartsAndAsksForTheExactLe() throws Exception {
		// the card only signs when it is asked for exactly the length of its signature, so internal authenticate is sent again
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(10)
				.withSelectApplication(select -> select.inParts(16))
				.withInternalAuthenticate(authenticate -> authenticate.exactLe().inParts(16))
				.build();

		Mts7ApduExchanges exchanges = card.read();

		// select application in three parts, get next data, internal authenticate twice, and three more parts of the signature
		assertThat(card).hasReceivedCommands(9);

		Mts7Card verified = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).create(exchanges);
		assertThat(verified).hasVerifiedKeyPair();
		assertEquals(10, verified.getParticipantIdentifier());
	}

	@Test
	public void testCardWhichReturnsEveryResponseInPartsAndAsksForTheExactLeWithProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(10)
				.withSelectApplication(select -> select.inParts(16))
				.withInternalAuthenticate(authenticate -> authenticate.exactLe().inParts(16))
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();
		processor.start();

		new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null);
		Mts7Card verified = processor.waitForVerify(0);
		processor.close();

		assertThat(card).hasReceivedCommands(9);
		assertThat(verified).hasVerifiedKeyPair();
		assertEquals(10, verified.getParticipantIdentifier());
	}

	// a card which is not valid is to blame for that, whatever else it did

	@Test
	public void testCardWhichDoesNotReturnTheApplicationRelatedDataIsToBlame() throws Exception {
		// Every card has the application-related data, so a card which hides it is to blame, also if it has the private key: it rejects GET DATA of
		// it with wrong length, although there are no other lengths to send it with.
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.wrongLength())
				.build();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> card.read());

		assertArrayEquals(GET_APPLICATION_RELATED_DATA_COMMAND, e.getCommand());
	}

	@Test
	public void testCardWhichDoesNotReturnTheApplicationRelatedDataIsToBlameWithProcessor() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.wrongLength())
				.build();
		Mts7Processor processor = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()).create();
		processor.start();

		assertThatRead(() -> new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null))
				.blamesTheCardWith(UnexpectedCardResponseException.class);
		processor.close();
	}

	@Test
	public void testClonedCardWhichDoesNotReturnTheApplicationRelatedDataIsToBlame() throws Exception {
		// and so is a cloned card
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withSelectApplication(select -> select.empty())
				.withGetApplicationRelatedData(data -> data.wrongLength())
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();

		assertThrows(InvalidCardMts7Exception.class, () -> card.read());
	}

	@Test
	public void testCardWhichStopsRespondingIsToBlameForWhatWasRead() throws Exception {
		InFlightMts7CardFactory factory =
				new InFlightMts7CardFactory(new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()), new SecureRandom());

		// one byte which is not a Mobile Ticket Bundle, and then the card stops responding at internal authenticate
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.response(new byte[] { (byte) 0xA0, (byte) 0x90, 0x00 }))
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();

		assertThatRead(() -> factory.create(card, null))
				.isInstanceOf(InvalidCardMts7Exception.class)
				.hasSuppressedLost();
	}

	@Test
	public void testValidCardWhichStopsRespondingIsNotToBlame() throws Exception {
		InFlightMts7CardFactory factory =
				new InFlightMts7CardFactory(new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked()), new SecureRandom());

		// a valid MTB, so nothing shows that the card is not valid
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();

		assertThatRead(() -> factory.create(card, null)).isLost();
	}

	@Test
	public void testCardWhichStopsRespondingIsToBlameAlsoBeforeTheProcessorRuns() throws Exception {
		// an executor which has not got to the processor when the card stops responding
		List<Runnable> queued = new ArrayList<>();
		InFlightMts7CardFactory factory =
				new InFlightMts7CardFactory(new VerifyKeyPairMts7ProcessorFactory(queued::add, RevokedCards.notChecked()), new SecureRandom());

		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withGetMobileTicketBundle(mtb -> mtb.response(new byte[] { (byte) 0xA0, (byte) 0x90, 0x00 }))
				.withInternalAuthenticate(authenticate -> authenticate.lost())
				.build();

		assertThatRead(() -> factory.create(card, null))
				.isInstanceOf(InvalidCardMts7Exception.class)
				.hasSuppressedLost();

		// the processing was run by the thread which waited for it, so the executor does not run it again
		assertEquals(1, queued.size());
		queued.get(0).run();
	}

	@Test
	public void testCardWhichRejectsExtendedLengthGetResponseDowngradesSubsequentParts() throws Exception {
		// card accepts extended GET NEXT DATA in 3 parts, rejects extended GET RESPONSE with 6700, and answers short GET RESPONSE for parts 2 and 3
		EmulatedMts7Card delegate = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(10)
				.build();
		byte[] mtb = delegate.getResources().getMobileTicketBundle();
		int split1 = mtb.length / 3;
		int split2 = (mtb.length * 2) / 3;

		byte[] part1 = withStatusWord(Arrays.copyOfRange(mtb, 0, split1), 0x61, 0x00);
		byte[] part2 = withStatusWord(Arrays.copyOfRange(mtb, split1, split2), 0x61, 0x00);
		byte[] part3 = withStatusWord(Arrays.copyOfRange(mtb, split2, mtb.length), 0x90, 0x00);
		byte[] wrongLength = new byte[] { 0x67, 0x00 };

		for (boolean withProcessor : new boolean[] { false, true }) {
			List<byte[]> received = new ArrayList<>();
			int[] getResponseShortCalls = { 0 };
			// on a reader which supports extended length, as the card says that it does too
			Mts7Exchange card = new Mts7Exchange() {

				@Override
				public boolean isExtendedLengthSupported() {
					return true;
				}

				@Override
				public byte[] transceive(byte[] command) throws IOException {
					received.add(command.clone());
					if (Arrays.equals(command, GET_NEXT_DATA_EXTENDED_LENGTH)) {
						return part1;
					}
					if (Arrays.equals(command, GET_RESPONSE_EXTENDED_LENGTH)) {
						return wrongLength;
					}
					if (Arrays.equals(command, GET_RESPONSE_SHORT_LENGTH)) {
						return getResponseShortCalls[0]++ == 0 ? part2 : part3;
					}
					return delegate.transceive(command);
				}
			};

			Mts7ApduExchanges exchanges = withProcessor ? readWithProcessor(card, random()) : read(card, random());

			// extended GET RESPONSE is sent only once; the third part uses short GET RESPONSE directly
			assertRead(received, exchanges, mtb,
					GET_NEXT_DATA_EXTENDED_LENGTH,
					GET_RESPONSE_EXTENDED_LENGTH,
					GET_RESPONSE_SHORT_LENGTH,
					GET_RESPONSE_SHORT_LENGTH);
			assertVerifiedPrivateKey(exchanges);
		}
	}

	@Test
	public void testCardWhichRejectsExtendedGetResponseThenAsksExactLeDowngradesToShortLength() throws Exception {
		// card rejects extended GET RESPONSE with 6700, asks for exact Le on part 2 with 6Cxx, and then returns part 3 to standard short GET RESPONSE (Le=00)
		EmulatedMts7Card delegate = EmulatedMts7Card.newBuilder(issuer)
				.withParticipantId(10)
				.build();
		byte[] mtb = delegate.getResources().getMobileTicketBundle();
		int split1 = mtb.length / 3;
		int split2 = split1 + 16;

		byte[] part1 = withStatusWord(Arrays.copyOfRange(mtb, 0, split1), 0x61, 0x00);
		byte[] part2 = withStatusWord(Arrays.copyOfRange(mtb, split1, split2), 0x61, 0x00);
		byte[] part3 = withStatusWord(Arrays.copyOfRange(mtb, split2, mtb.length), 0x90, 0x00);
		byte[] wrongLength = new byte[] { 0x67, 0x00 };
		byte[] wrongLe16 = new byte[] { 0x6C, 0x10 };
		byte[] getResponseLe16 = Mts7Commands.newGetResponseBuilder().withNe(16).build().getBytes();

		List<byte[]> received = new ArrayList<>();
		int[] shortCalls = { 0 };
		// on a reader which supports extended length, as the card says that it does too
		Mts7Exchange card = new Mts7Exchange() {

			@Override
			public boolean isExtendedLengthSupported() {
				return true;
			}

			@Override
			public byte[] transceive(byte[] command) throws IOException {
				received.add(command.clone());
				if (Arrays.equals(command, GET_NEXT_DATA_EXTENDED_LENGTH)) {
					return part1;
				}
				if (Arrays.equals(command, GET_RESPONSE_EXTENDED_LENGTH)) {
					return wrongLength;
				}
				if (Arrays.equals(command, GET_RESPONSE_SHORT_LENGTH)) {
					return shortCalls[0]++ == 0 ? wrongLe16 : part3;
				}
				if (Arrays.equals(command, getResponseLe16)) {
					return part2;
				}
				return delegate.transceive(command);
			}
		};

		Mts7ApduExchanges exchanges = read(card, random());

		assertRead(received, exchanges, mtb,
				GET_NEXT_DATA_EXTENDED_LENGTH,
				GET_RESPONSE_EXTENDED_LENGTH,
				GET_RESPONSE_SHORT_LENGTH,
				getResponseLe16,
				GET_RESPONSE_SHORT_LENGTH);
		assertVerifiedPrivateKey(exchanges);
	}

	private static byte[] withStatusWord(byte[] data, int sw1, int sw2) {
		byte[] response = Arrays.copyOf(data, data.length + 2);
		response[data.length] = (byte) sw1;
		response[data.length + 1] = (byte) sw2;
		return response;
	}
}
