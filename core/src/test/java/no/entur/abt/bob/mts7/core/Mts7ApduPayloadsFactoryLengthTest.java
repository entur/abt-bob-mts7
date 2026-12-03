package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.exception.MalformedCardCommandException;
import no.entur.abt.bob.mts7.emulator.CommandApduBuilder;
import no.entur.abt.bob.mts7.emulator.StatusWords;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;

/**
 * The card may reject the length which the reader asks for (67 00), or ask for another Le (6C xx), after which the reader sends the command again. Whoever
 * stops then is to blame: the reader if it had a length left to try, the card if it rejects the last length, or the length which it asked for.
 */

public class Mts7ApduPayloadsFactoryLengthTest extends AbstractMts7ApduPayloadsFactoryTest {

	// the card asks for the Le of its signature (6C 40)
	private static final byte[] WRONG_LE = StatusWords.wrongLe(SIGNATURE.length);

	// internal authenticate with the Le which the card asks for
	private static final byte[] INTERNAL_AUTHENTICATE_WITH_EXACT_LE = CommandApduBuilder.internalAuthenticate(CHALLENGE)
			.withLe(SIGNATURE.length)
			.build();

	// internal authenticate with an Le for less than an RSA signature, which the card may not be able to return its signature within
	private static final byte[] INTERNAL_AUTHENTICATE_WITH_SHORT_LE = CommandApduBuilder.internalAuthenticate(CHALLENGE)
			.withLe(0x40)
			.build();

	private static final byte[] EXTENDED_INTERNAL_AUTHENTICATE_COMMAND = CommandApduBuilder.internalAuthenticate(CHALLENGE)
			.withExtendedLength()
			.withLe(0x0000)
			.build();

	private static final byte[] GET_NEXT_DATA_SHORT_COMMAND = CommandApduBuilder.getNextData(0x7F21)
			.withLe(0x00)
			.build();

	@Test
	public void testSelectedApplicationWhoseGetResponseIsRejectedIsReadOn() throws Exception {
		// The card selected the application (61xx), but rejects the lengths of GET RESPONSE. The readers then retrieve the application-related data
		// with GET DATA and read the card on, so the card must still be checked.
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(GET_APPLICATION_RELATED_DATA_COMMAND, APPLICATION_RELATED_DATA_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertFalse(payloads.hasSelectApplicationOutput());
		assertArrayEquals(GET_RESPONSE_SHORT_COMMAND,
				assertInstanceOf(InsufficientCardCommandsException.class, payloads.getSelectApplicationProblem()).getCommand());
		assertArrayEquals(APPLICATION_RELATED_DATA, payloads.getApplicationRelatedDataOutput());
		assertArrayEquals(MOBILE_TICKET_BUNDLE, payloads.getGetDataOutput());
		assertArrayEquals(SIGNATURE, payloads.getInternalAuthenticateOutput());
	}

	@Test
	public void testApplicationRelatedDataRejectedAfterTheSelectedApplicationIsCardProblem() {
		// the card selected the application but rejects the lengths of GET RESPONSE, and does not return the application-related data to GET DATA either
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(GET_APPLICATION_RELATED_DATA_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testRejectedExtendedSelectIsReaderProblem() {
		// a card which did not say that there is more has not selected the application
		byte[] extendedSelect = CommandApduBuilder.select(SELECTED_APPLICATION_IDENTIFIER)
				.withExtendedLength()
				.withLe(0x0000)
				.build();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(extendedSelect, StatusWords.WRONG_LENGTH)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testWrongLengthToExtendedLengthIsSentAgain() throws Exception {
		// a card need not support extended length (MTS7 section 3.1.4)
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, GET_DATA_RESPONSE_SECOND_PART)
				.withExchange(EXTENDED_INTERNAL_AUTHENTICATE_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, SIGNATURE_RESPONSE_SECOND_PART)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertEquals(expectedPayloads, payloads);
	}

	@Test
	public void testInternalAuthenticateNotSentAgainWithShortLeIsReaderProblem() throws Exception {
		// reported once the card has been checked at door 2
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(EXTENDED_INTERNAL_AUTHENTICATE_COMMAND, StatusWords.WRONG_LENGTH)
				.build();

		Mts7ApduPayloads incomplete = factory.createCard(exchanges);

		assertArrayEquals(EXTENDED_INTERNAL_AUTHENTICATE_COMMAND,
				assertInstanceOf(InsufficientCardCommandsException.class, incomplete.getReaderProblem()).getCommand());
	}

	@Test
	public void testGetResponseNotSentAgainWithShortLeIsReaderProblem() {
		// reported at once, as the MTB is missing
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testRejectedShortLeWhichIsSentAgainIsAccepted() throws Exception {
		// a short Le which is rejected and sent again is not held against the card if it then returns the data
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_SHORT_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(GET_NEXT_DATA_SHORT_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertEquals(expectedPayloads, factory.createCard(exchanges));
	}

	@Test
	public void testMobileTicketBundleRejectedAtEveryLengthIsCardProblem() {
		// a card which rejects a short Le of 00 as the last thing cannot be read, so it must not get away with blaming the reader for that
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(GET_NEXT_DATA_SHORT_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
		assertArrayEquals(GET_NEXT_DATA_SHORT_COMMAND, e.getCommand());
	}

	@Test
	public void testGetResponseRejectedAtEveryLengthIsCardProblem() {
		// a card which rejects a short Le of 00 as the last thing cannot be read, so it must not get away with blaming the reader for that
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testSignatureRejectedAtEveryLengthIsCardProblem() {
		// as a cloned card would, to get around door 3
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, StatusWords.more(0x00))
				.withExchange(GET_RESPONSE_SHORT_COMMAND, StatusWords.WRONG_LENGTH)
				.build();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
		assertArrayEquals(GET_RESPONSE_SHORT_COMMAND, e.getCommand());
	}

	@Test
	public void testApplicationRelatedDataRejectedAtEveryLengthIsCardProblem() {
		// a card which rejects a short Le of 00 as the last thing cannot be read, so it must not get away with blaming the reader for that
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, StatusWords.SUCCESS)
				.withExchange(GET_APPLICATION_RELATED_DATA_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testReaderWhichStoppedAtTheExtendedLengthOfTheSignatureIsReaderProblem() throws Exception {
		// a reader which stopped at the extended length is still to blame
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, StatusWords.more(0x00))
				.withExchange(GET_RESPONSE_COMMAND, StatusWords.WRONG_LENGTH)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertInstanceOf(InsufficientCardCommandsException.class, payloads.getInternalAuthenticateProblem());
	}

	@Test
	public void testReaderWhichStoppedAtTheExtendedLengthOfTheMobileTicketBundleIsReaderProblem() {
		// a reader which stopped at the extended length is still to blame
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testRejectedSelectWithoutLeIsCardProblem() {
		// select application without Le, as in MTS7 appendix A
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, StatusWords.WRONG_LENGTH)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testRejectedSelectWithLeOf00IsCardProblem() {
		// select application with a short Le of 00, as in MTS7 section 4.1.1
		byte[] selectWithLe = CommandApduBuilder.select(SELECTED_APPLICATION_IDENTIFIER)
				.withLe(0x00)
				.build();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(selectWithLe, StatusWords.WRONG_LENGTH)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testRejectedInternalAuthenticateWithLeOf00IsCardProblem() {
		// internal authenticate with a short Le of 00, as in MTS7 section 4.1.4
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, StatusWords.WRONG_LENGTH)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testRejectedSelectWithAnotherLeIsReaderProblem() {
		// but not with another Le than those of the examples in MTS7
		byte[] selectWithOtherLe = CommandApduBuilder.select(SELECTED_APPLICATION_IDENTIFIER)
				.withLe(0x10)
				.build();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(selectWithOtherLe, StatusWords.WRONG_LENGTH)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testWrongLeIsSentAgain() throws Exception {
		// the card asks for the exact Le (ISO/IEC 7816-4 section 5.6)
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, WRONG_LE)
				.withExchange(INTERNAL_AUTHENTICATE_WITH_EXACT_LE, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertEquals(expectedPayloads, payloads);
	}

	@Test
	public void testWrongLeToSelectAndGetNextDataIsSentAgain() throws Exception {
		// the card asks for the exact Le (ISO/IEC 7816-4 section 5.6), also to select application and get next data
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, StatusWords.wrongLe(0x2B))
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, StatusWords.wrongLe(0x00))
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertEquals(expectedPayloads, payloads);
	}

	@Test
	public void testInternalAuthenticateNotSentAgainWithTheLeWhichTheCardAskedForIsReaderProblem() throws Exception {
		// reported once the card has been checked at door 2
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, WRONG_LE)
				.build();

		Mts7ApduPayloads incomplete = factory.createCard(exchanges);

		assertArrayEquals(WRONG_LE, assertInstanceOf(InsufficientCardCommandsException.class, incomplete.getReaderProblem()).getResponse());
	}

	@Test
	public void testCardWhichAsksForAnotherLeAgainIsCardProblem() {
		// the card asks for another Le, although it was sent the one which it asked for
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, WRONG_LE)
				.withExchange(INTERNAL_AUTHENTICATE_WITH_EXACT_LE, WRONG_LE)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testCardWhichRejectsTheLeWhichItAskedForIsCardProblem() {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, WRONG_LE)
				.withExchange(INTERNAL_AUTHENTICATE_WITH_EXACT_LE, StatusWords.WRONG_LENGTH)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testSelectNotSentAgainWithTheLeWhichTheCardAskedForIsReaderProblem() {
		// reported at once, as the card did not execute it
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, StatusWords.wrongLe(0x2B))
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testRejectedInternalAuthenticateWithShortLeIsReaderProblem() {
		// an Le for less than an RSA signature, which the card may not be able to return its signature within
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_WITH_SHORT_LE, NOT_SATISFIED)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertTrue(e.getMessage().contains("Le for 64 bytes"), e.getMessage());
	}

	@Test
	public void testInternalAuthenticateWithShortLeWhichTheCardAcceptsIsAccepted() throws Exception {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_WITH_SHORT_LE, SIGNATURE_RESPONSE)
				.build();

		assertEquals(expectedPayloads, factory.createCard(exchanges));
	}

	@Test
	public void testInternalAuthenticateWithLeOf00NotSatisfiedIsCardProblem() {
		// with an Le of 00, as in MTS7, the card is to blame
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, NOT_SATISFIED)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testRejectedInternalAuthenticateWithTheShortLeWhichTheCardAskedForIsCardProblem() {
		// as with the Le of 00, the card is to blame
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, StatusWords.wrongLe(0x40))
				.withExchange(INTERNAL_AUTHENTICATE_WITH_SHORT_LE, NOT_SATISFIED)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testRejectedInternalAuthenticateWithAnotherShortLeThanTheCardAskedForIsReaderProblem() {
		// the card asked for another Le than the one which the reader sent
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, StatusWords.wrongLe(0x48))
				.withExchange(INTERNAL_AUTHENTICATE_WITH_SHORT_LE, NOT_SATISFIED)
				.build();

		assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
	}
}
