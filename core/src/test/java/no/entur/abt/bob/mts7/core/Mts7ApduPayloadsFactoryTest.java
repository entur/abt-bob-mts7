package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.Mts7Exception;
import no.entur.abt.bob.mts7.api.exception.UnexpectedCardResponseException;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;
import no.entur.abt.bob.mts7.emulator.CommandApduBuilder;
import no.entur.abt.bob.mts7.emulator.StatusWords;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;

/**
 * Valid reads, which MTB is kept, and the application-related data. Responses in parts, lengths and problems of the reader each have a test class of their
 * own.
 */

public class Mts7ApduPayloadsFactoryTest extends AbstractMts7ApduPayloadsFactoryTest {

	@Test
	public void testParseSingleDataResponse() throws Mts7Exception {
		Mts7ApduExchanges exchanges = new Mts7ApduExchanges();
		exchanges.add(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE);
		exchanges.add(GET_DATA_COMMAND, GET_DATA_RESPONSE);
		exchanges.add(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE);

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		Mts7ApduPayloads binaryCard = new Mts7ApduPayloads();
		binaryCard.setSelectApplicationOutput(SELECT_APPLICATION_OUTPUT);
		binaryCard.setGetDataOutput(MOBILE_TICKET_BUNDLE);
		binaryCard.setInternalAuthenticateInput(CHALLENGE);
		binaryCard.setInternalAuthenticateOutput(SIGNATURE);

		assertEquals(decoded, binaryCard);
	}

	@Test
	public void testIgnoreUnsuccessfulInternalAuthenticateAfterGetData() throws Exception {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, NOT_SATISFIED)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertEquals(expectedPayloads, decoded);
	}

	@Test
	public void testIgnoreUnsuccessfulInternalAuthenticateBeforeGetData() throws Exception {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, NOT_SATISFIED)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_COMMAND, GET_DATA_RESPONSE_SECOND_PART)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads decoded = factory.createCard(exchanges);

		assertEquals(expectedPayloads, decoded);
	}

	@Test
	public void testUnsuccessfulInternalAuthenticateIsNotGetData() {
		// nothing but an unsuccessful internal authenticate between select application and the final internal authenticate
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, NOT_SATISFIED)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(MissingCardCommandsException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testUnexpectedResponseIsCardProblem() {
		// the card does not have the application
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, FILE_NOT_FOUND)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		InvalidCardMts7Exception e = assertThrows(InvalidCardMts7Exception.class, () -> factory.createCard(exchanges));
		assertInstanceOf(UnexpectedCardResponseException.class, e);
		assertEquals("Unexpected response from the card: status word 6A82", e.getMessage());
	}

	@Test
	public void testSelectOfTheFullApplicationIdentifier() throws Exception {
		// it starts with the part which MTS7 selects
		byte[] select = CommandApduBuilder.select(APPLICATION_IDENTIFIER)
				.withLe(0x00)
				.build();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(select, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertNotNull(factory.createCard(exchanges));
	}

	@Test
	public void testGetDataWithoutLeWhichTheCardReturnedDataToIsAccepted() throws Exception {
		// the card is then checked like any other, so that a card which is not valid is not reported as a problem with the reader
		byte[] getDataWithoutLe = CommandApduBuilder.getData(0x7F21).build();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(getDataWithoutLe, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertEquals(expectedPayloads, factory.createCard(exchanges));
	}

	@Test
	public void testGetResponseWithoutLeWhichTheCardReturnedDataToIsAccepted() throws Exception {
		// the card is then checked like any other, so that a card which is not valid is not reported as a problem with the reader
		byte[] getResponseWithoutLe = CommandApduBuilder.getResponse().build();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART)
				.withExchange(getResponseWithoutLe, GET_DATA_RESPONSE_SECOND_PART)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertEquals(expectedPayloads, factory.createCard(exchanges));
	}

	@Test
	public void testInternalAuthenticateWithoutLeWhichTheCardReturnedDataToIsAccepted() throws Exception {
		// the card is then checked like any other, so that a card which is not valid is not reported as a problem with the reader
		byte[] internalAuthenticateWithoutLe = CommandApduBuilder.internalAuthenticate(CHALLENGE).build();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(internalAuthenticateWithoutLe, SIGNATURE_RESPONSE)
				.build();

		assertEquals(expectedPayloads, factory.createCard(exchanges));
	}

	@Test
	public void testNoNextMobileTicketBundle() throws Exception {
		// a reader which looks for more than the first MTB gets referenced data not found (MTS7 section 4.1.2)
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, REFERENCED_DATA_NOT_FOUND)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertArrayEquals(MOBILE_TICKET_BUNDLE, payloads.getGetDataOutput());
	}

	@Test
	public void testNoMobileTicketBundleIsCardProblem() {
		// the card MUST have at least one MTB (MTS7 section 3.1.5)
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, REFERENCED_DATA_NOT_FOUND)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testFirstMobileTicketBundleIsKept() throws Exception {
		// the card is authenticated with the public key of the first MTB (MTS7 appendix A)
		byte[] other = ByteArrayHexStringConverter.hexStringToByteArray("A09000");

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, other)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertArrayEquals(MOBILE_TICKET_BUNDLE, payloads.getGetDataOutput());
	}

	@Test
	public void testApplicationRelatedDataFromGetData() throws Exception {
		// the card need not return it in the select application response (MTS7 section 4.1.1)
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, StatusWords.SUCCESS)
				.withExchange(GET_APPLICATION_RELATED_DATA_COMMAND, APPLICATION_RELATED_DATA_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		Mts7ApduPayloads payloads = factory.createCard(exchanges);

		assertEquals(0, payloads.getSelectApplicationOutput().length);
		assertArrayEquals(APPLICATION_RELATED_DATA, payloads.getApplicationRelatedDataOutput());
		assertArrayEquals(MOBILE_TICKET_BUNDLE, payloads.getGetDataOutput());
	}

	@Test
	public void testApplicationRelatedDataNotFoundIsCardProblem() {
		// the card must have it, when it does not return it in the select application response
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, StatusWords.SUCCESS)
				.withExchange(GET_APPLICATION_RELATED_DATA_COMMAND, REFERENCED_DATA_NOT_FOUND)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(UnexpectedCardResponseException.class, () -> factory.createCard(exchanges));
	}
}
