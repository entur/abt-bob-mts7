package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.apdu.ResponseAPDU;
import no.entur.abt.bob.mts7.api.exception.InsufficientCardCommandsException;
import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.exception.UnexpectedCardCommandException;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.test.apdu.Mts7Commands;

/**
 * Every response may come in parts (MTS7 section 2.1): the card says that there is more (61xx), and the reader retrieves it with GET RESPONSE. Whoever
 * stops before the last part is to blame.
 */

public class Mts7ApduPayloadsFactoryResponsesInPartsTest extends AbstractMts7ApduPayloadsFactoryTest {

	@Test
	public void testParseMultipleDataResponse() throws Mts7Exception {
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE);

		// the MTB in four parts
		int segments = 4;
		int segmentLength = MOBILE_TICKET_BUNDLE.length / segments + MOBILE_TICKET_BUNDLE.length % segments;

		int offset = 0;
		while (offset < MOBILE_TICKET_BUNDLE.length) {

			int limit = Math.min(offset + segmentLength, MOBILE_TICKET_BUNDLE.length);

			int length = limit - offset;

			byte[] payload = new byte[length + 2];
			System.arraycopy(MOBILE_TICKET_BUNDLE, offset, payload, 0, length);

			boolean last = limit == MOBILE_TICKET_BUNDLE.length;

			if (last) {
				payload[payload.length - 1] = 0x00;
				payload[payload.length - 2] = (byte) 0x90;
			} else {
				payload[payload.length - 1] = 0x00;
				payload[payload.length - 2] = (byte) 0x61;
			}

			if (offset == 0) {
				exchanges.add(GET_DATA_COMMAND, payload);
			} else {
				exchanges.add(GET_RESPONSE_COMMAND, payload);
			}

			offset += length;
		}

		exchanges.add(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE);

		assertEquals(6, exchanges.getExchanges().size());

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertArrayEquals(SELECT_APPLICATION_OUTPUT, decoded.getSelectApplicationOutput());
		assertArrayEquals(CHALLENGE, decoded.getInternalAuthenticateInput());
		assertArrayEquals(SIGNATURE, decoded.getInternalAuthenticateOutput());

		assertArrayEquals(MOBILE_TICKET_BUNDLE, decoded.getGetDataOutput());

		assertEquals(expectedPayloads, decoded);
	}

	@Test
	public void testMobileTicketBundleInTwoParts() throws Exception {
		// guard the parts of the MTB which the tests below use
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_COMMAND, GET_DATA_RESPONSE_SECOND_PART)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertEquals(expectedPayloads, decoded);
	}

	@Test
	public void testContinueWithoutDataIsMore() throws Exception {
		// 61xx means that there is more, also with no data in this part of the response
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, MORE)
				.withExchange(GET_RESPONSE_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertArrayEquals(MOBILE_TICKET_BUNDLE, payloads.getGetDataOutput());
	}

	@Test
	public void testFailedGetResponseIsRejected() {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_COMMAND, FILE_NOT_FOUND)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));

		assertArrayEquals(GET_RESPONSE_COMMAND, e.getCommand());
		assertArrayEquals(FILE_NOT_FOUND, e.getResponse());
	}

	@Test
	public void testFailedGetResponseIsRejectedWhenFollowedByAnotherGetNextData() {
		// whether the failure is detected must not depend on what happens to follow the failed response
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_COMMAND, FILE_NOT_FOUND)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));

		assertArrayEquals(GET_RESPONSE_COMMAND, e.getCommand());
		assertArrayEquals(FILE_NOT_FOUND, e.getResponse());
	}

	@Test
	public void testIncompleteResponseIsRejected() {
		// the card says there is more to get (61xx), but no get response follows: the reader did not retrieve it (MTS7, section 4.1.3)
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		InsufficientCardCommandsException e = assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(exchanges));

		assertArrayEquals(GET_NEXT_DATA_COMMAND, e.getCommand());
		assertArrayEquals(GET_DATA_RESPONSE_FIRST_PART, e.getResponse());
	}

	@Test
	public void testIncompleteResponseBeforeInternalAuthenticateIsReaderProblem() {
		// the card says there is more to get (61xx), but the reader goes on to internal authenticate
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		InsufficientCardCommandsException e = assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(exchanges));

		assertArrayEquals(GET_NEXT_DATA_COMMAND, e.getCommand());
		assertArrayEquals(GET_DATA_RESPONSE_FIRST_PART, e.getResponse());
	}

	@Test
	public void testFailedGetResponseInTheMiddleIsRejected() {
		// do not silently drop the data from a get response which failed
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_COMMAND, FILE_NOT_FOUND)
				.withExchange(GET_RESPONSE_COMMAND, GET_DATA_RESPONSE_SECOND_PART)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		UnexpectedCardResponseException e = assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));

		assertArrayEquals(FILE_NOT_FOUND, e.getResponse());
	}

	@Test
	public void testGetResponseAfterCompleteResponseIsRejected() {
		// get response is only valid when the previous response said there was more (61xx); do not append it to a complete response
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(GET_RESPONSE_COMMAND, GET_DATA_RESPONSE_SECOND_PART)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		UnexpectedCardCommandException e = assertThrows(UnexpectedCardCommandException.class, () -> factory.createCard(exchanges));

		assertArrayEquals(GET_RESPONSE_COMMAND, e.getCommand());
	}

	@Test
	public void testSelectApplicationResponseInParts() throws Exception {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, SELECT_APPLICATION_RESPONSE_SECOND_PART)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertEquals(expectedPayloads, payloads);
	}

	@Test
	public void testRestOfTheSelectApplicationResponseNotRetrievedIsReaderProblem() throws Exception {
		// the reader did not retrieve the rest, which is reported once the card has been checked
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE_FIRST_PART)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads incomplete = factory.createCard(exchanges);

		assertFalse(incomplete.hasSelectApplicationOutput());
		assertArrayEquals(SELECT_BOB_COMMAND, assertInstanceOf(InsufficientCardCommandsException.class, incomplete.getReaderProblem()).getCommand());
		assertArrayEquals(MOBILE_TICKET_BUNDLE, incomplete.getGetDataOutput());
		assertArrayEquals(SIGNATURE, incomplete.getInternalAuthenticateOutput());
	}

	@Test
	public void testInternalAuthenticateResponseInParts() throws Exception {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, SIGNATURE_RESPONSE_SECOND_PART)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertEquals(expectedPayloads, payloads);
	}

	@Test
	public void testRestOfTheSignatureNotRetrievedIsReaderProblem() throws Exception {
		// the reader did not retrieve the rest, which is reported once the card has been checked at door 2
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE_FIRST_PART)
				.build();

		Mts7ApduPayloads incomplete = factory.createCard(exchanges);

		assertFalse(incomplete.hasInternalAuthenticateOutput());
		assertArrayEquals(INTERNAL_AUTHENTICATE_COMMAND, assertInstanceOf(InsufficientCardCommandsException.class, incomplete.getReaderProblem()).getCommand());
		assertArrayEquals(MOBILE_TICKET_BUNDLE, incomplete.getGetDataOutput());
	}

	@Test
	public void testRestOfTheSignatureNotReturnedIsCardProblem() {
		// the card fails to return the rest
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, NOT_SATISFIED)
				.build();

		UnexpectedCardResponseException failed = assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));

		assertArrayEquals(GET_RESPONSE_SHORT_COMMAND, failed.getCommand());
	}

	@Test
	public void testEachMissingResponseHasItsOwnReaderProblem() throws Exception {
		// neither the rest of the select application response nor the signature was retrieved
		byte[] wrongLe = ResponseAPDU.newBuilder()
				.withStatusWord(0x6C, 0x40)
				.build()
				.getBytes();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE_FIRST_PART)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, wrongLe)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertArrayEquals(SELECT_BOB_COMMAND, assertInstanceOf(InsufficientCardCommandsException.class, payloads.getSelectApplicationProblem()).getCommand());
		assertArrayEquals(INTERNAL_AUTHENTICATE_COMMAND,
				assertInstanceOf(InsufficientCardCommandsException.class, payloads.getInternalAuthenticateProblem()).getCommand());
		assertFalse(payloads.hasApplicationRelatedDataProblem());
		// the first one
		assertSame(payloads.getSelectApplicationProblem(), payloads.getReaderProblem());
	}

	@Test
	public void testCardWhichKeepsSayingThereIsMoreIsCardProblem() throws Exception {
		// as many GET RESPONSE commands as the readers in this library send, after which the card is to blame
		Mts7ApduExchanges.Builder builder = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, MORE);
		for (int i = 0; i < Mts7ApduPayloadsFactory.MAXIMUM_GET_RESPONSE_COMMANDS; i++) {
			builder.withExchange(GET_RESPONSE_COMMAND, MORE);
		}
		Mts7ApduExchanges exchanges = builder
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testReaderWhichStopsBeforeTheLastGetResponseIsReaderProblem() throws Exception {
		// one GET RESPONSE less than the readers in this library send, so the reader stopped too early
		Mts7ApduExchanges.Builder builder = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, MORE);
		for (int i = 0; i < Mts7ApduPayloadsFactory.MAXIMUM_GET_RESPONSE_COMMANDS - 1; i++) {
			builder.withExchange(GET_RESPONSE_COMMAND, MORE);
		}
		Mts7ApduExchanges exchanges = builder
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testLengthRetriesOfGetResponseDoNotCountTowardsLimit() throws Exception {
		// checking-error retries (6700 / 6Cxx) were not executed by the card, so MAXIMUM_GET_RESPONSE_COMMANDS - 1 executed GET RESPONSE commands is still a
		// reader problem even when preceded by retries
		byte[] wrongLe = ResponseAPDU.newBuilder()
				.withStatusWord(0x6C, 0x10)
				.build()
				.getBytes();
		byte[] getResponseLe16 = Mts7Commands.newGetResponseBuilder()
				.withNe(16)
				.build()
				.getBytes();

		// the first GET RESPONSE: extended, short, and then the Le which the card asked for
		Mts7ApduExchanges.Builder builder = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, MORE)
				.withExchange(GET_RESPONSE_COMMAND, WRONG_LENGTH)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, wrongLe)
				.withExchange(getResponseLe16, MORE);
		for (int i = 0; i < Mts7ApduPayloadsFactory.MAXIMUM_GET_RESPONSE_COMMANDS - 2; i++) {
			builder.withExchange(GET_RESPONSE_SHORT_COMMAND, MORE);
		}
		Mts7ApduExchanges exchanges = builder
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(InsufficientCardCommandsException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testCardWhichKeepsSayingThereIsMoreAfterLengthRetryIsCardProblem() throws Exception {
		Mts7ApduExchanges.Builder builder = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, MORE)
				.withExchange(GET_RESPONSE_COMMAND, WRONG_LENGTH);
		for (int i = 0; i < Mts7ApduPayloadsFactory.MAXIMUM_GET_RESPONSE_COMMANDS; i++) {
			builder.withExchange(GET_RESPONSE_SHORT_COMMAND, MORE);
		}
		Mts7ApduExchanges exchanges = builder
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}
}
