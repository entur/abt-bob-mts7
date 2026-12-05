package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.MalformedCardResponseException;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.core.exception.MalformedCardCommandException;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;
import no.entur.abt.bob.mts7.core.exception.UnexpectedCardCommandException;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.test.apdu.Mts7Commands;

/**
 * Exchanges which cannot be from a card are a problem with the reader, never a RuntimeException. Every command is checked before the response of the
 * card, as the card can only answer the command it got.
 */

public class Mts7ApduPayloadsFactoryReaderProblemTest extends AbstractMts7ApduPayloadsFactoryTest {

	@Test
	public void testNoExchangesAreReaderProblem() {
		assertThrows(MissingCardCommandsException.class, () -> factory.createCard(null));
	}

	@Test
	public void testEmptyExchangesAreReaderProblem() {
		assertThrows(MissingCardCommandsException.class, () -> factory.createCard(new Mts7ApduExchanges()));
	}

	@Test
	public void testMissingCommandIsReaderProblem() {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(null, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertTrue(e.getMessage().startsWith("Malformed command"), e.getMessage());
	}

	@Test
	public void testEmptyCommandIsReaderProblem() {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(new byte[0], GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertTrue(e.getMessage().startsWith("Malformed command"), e.getMessage());
	}

	@Test
	public void testCommandOfThreeBytesIsReaderProblem() {
		// shorter than the header of a command
		byte[] command = { 0x00, (byte) 0xCA, 0x7F };

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(command, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertTrue(e.getMessage().startsWith("Malformed command"), e.getMessage());
	}

	@Test
	public void testMissingResponseIsReaderProblem() {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, null)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		MalformedCardResponseException e = assertThrows(MalformedCardResponseException.class, () -> factory.createCard(exchanges));
		assertTrue(e.getMessage().startsWith("Malformed response"), e.getMessage());
	}

	@Test
	public void testEmptyResponseIsReaderProblem() {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, new byte[0])
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		MalformedCardResponseException e = assertThrows(MalformedCardResponseException.class, () -> factory.createCard(exchanges));
		assertTrue(e.getMessage().startsWith("Malformed response"), e.getMessage());
	}

	@Test
	public void testResponseOfOneByteIsReaderProblem() {
		// shorter than a status word
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, new byte[] { (byte) 0x90 })
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		MalformedCardResponseException e = assertThrows(MalformedCardResponseException.class, () -> factory.createCard(exchanges));
		assertTrue(e.getMessage().startsWith("Malformed response"), e.getMessage());
	}

	@Test
	public void testMissingExchangeIsReaderProblem() {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();
		exchanges.getExchanges().add(1, null);

		assertThrows(MissingCardCommandsException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testMalformedInternalAuthenticateIsReaderProblem() {
		// says 32 bytes of data, but has 3
		byte[] command = ByteArrayHexStringConverter.hexStringToByteArray("0088000020" + "000000");

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(command, SIGNATURE_RESPONSE)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertEquals("Malformed command", e.getMessage());
	}

	@Test
	public void testInternalAuthenticateWithoutChallengeIsReaderProblem() {
		// the challenge SHALL be a SHA-256 hash, i.e. 32 bytes (MTS7, section 4.1.4)
		byte[] command = Mts7Commands.newInternalAuthenticateBuilder(new byte[0])
				.withNe(256)
				.build()
				.getBytes();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(command, SIGNATURE_RESPONSE)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertEquals("Challenge for internal authenticate of 0 bytes, not 32", e.getMessage());
	}

	@Test
	public void testChallengeOf16BytesIsReaderProblem() {
		// the challenge SHALL be a SHA-256 hash, i.e. 32 bytes (MTS7, section 4.1.4)
		byte[] command = Mts7Commands.newInternalAuthenticateBuilder(new byte[16])
				.withNe(256)
				.build()
				.getBytes();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(command, SIGNATURE_RESPONSE)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertEquals("Challenge for internal authenticate of 16 bytes, not 32", e.getMessage());
	}

	@Test
	public void testChallengeOf31BytesIsReaderProblem() {
		// the challenge SHALL be a SHA-256 hash, i.e. 32 bytes (MTS7, section 4.1.4)
		byte[] command = Mts7Commands.newInternalAuthenticateBuilder(new byte[31])
				.withNe(256)
				.build()
				.getBytes();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(command, SIGNATURE_RESPONSE)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertEquals("Challenge for internal authenticate of 31 bytes, not 32", e.getMessage());
	}

	@Test
	public void testChallengeOf33BytesIsReaderProblem() {
		// the challenge SHALL be a SHA-256 hash, i.e. 32 bytes (MTS7, section 4.1.4)
		byte[] command = Mts7Commands.newInternalAuthenticateBuilder(new byte[33])
				.withNe(256)
				.build()
				.getBytes();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(command, SIGNATURE_RESPONSE)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertEquals("Challenge for internal authenticate of 33 bytes, not 32", e.getMessage());
	}

	@Test
	public void testChallengeOf64BytesIsReaderProblem() {
		// the challenge SHALL be a SHA-256 hash, i.e. 32 bytes (MTS7, section 4.1.4)
		byte[] command = Mts7Commands.newInternalAuthenticateBuilder(new byte[64])
				.withNe(256)
				.build()
				.getBytes();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(command, SIGNATURE_RESPONSE)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertEquals("Challenge for internal authenticate of 64 bytes, not 32", e.getMessage());
	}

	@Test
	public void testChallengeIsCheckedBeforeTheResponse() {
		// the card rejects a challenge of the wrong length (wrong length), but that is the fault of the reader
		byte[] command = Mts7Commands.newInternalAuthenticateBuilder(new byte[16])
				.withNe(256)
				.build()
				.getBytes();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(command, WRONG_LENGTH)
				.build();

		assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testSelectOfAnotherApplicationIsReaderProblem() {
		byte[] selectOther = Mts7Commands.newSelectBuilder(ByteArrayHexStringConverter.hexStringToByteArray("A0000000041010")).build().getBytes();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(selectOther, FILE_NOT_FOUND)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(UnexpectedCardCommandException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testRejectedSelectOfTheFullApplicationIdentifierIsReaderProblem() {
		// only the 6 bytes of the RID and the application are submitted (MTS7 section 4.1.1), and the card need not have an application by a longer name
		byte[] select = Mts7Commands.newSelectBuilder(APPLICATION_IDENTIFIER)
				.withNe(256)
				.build()
				.getBytes();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(select, FILE_NOT_FOUND)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertTrue(e.getMessage().contains("16 bytes, not 6"), e.getMessage());
	}

	@Test
	public void testInternalAuthenticateWithoutLeIsReaderProblem() {
		// the card would rightly not return the signature
		byte[] command = Mts7Commands.newInternalAuthenticateBuilder(CHALLENGE).build().getBytes();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_DATA_COMMAND, GET_DATA_RESPONSE)
				.withExchange(command, SUCCESS)
				.build();

		MalformedCardCommandException e = assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
		assertTrue(e.getMessage().contains("without Le"), e.getMessage());
	}

	@Test
	public void testGetDataWithoutLeIsReaderProblem() {
		// the card would rightly not return the MTB
		byte[] getDataWithoutLe = Mts7Commands.newGetDataBuilder(0x7F21).build().getBytes();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(getDataWithoutLe, SUCCESS)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testGetDataWithDataIsReaderProblem() {
		byte[] getDataWithData = Mts7Commands.newGetDataBuilder(0x7F21)
				.withData(new byte[] { 0x01 })
				.build()
				.getBytes();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(getDataWithData, GET_DATA_RESPONSE)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testGetResponseWithoutLeIsReaderProblem() {
		// the card says that there was no more, so the rest of the MTB is missing because of the reader, not the card
		byte[] getResponseWithoutLe = Mts7Commands.newGetResponseBuilder().build().getBytes();

		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART)
				.withExchange(getResponseWithoutLe, SUCCESS)
				.withExchange(INTERNAL_AUTHENTICATE_COMMAND, SIGNATURE_RESPONSE)
				.build();

		assertThrows(MalformedCardCommandException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testTwoChainsFromThreeExchangesIsMissingCommands() {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE)
				.withExchange(GET_NEXT_DATA_COMMAND, GET_DATA_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_COMMAND, GET_DATA_RESPONSE_SECOND_PART)
				.build();

		assertThrows(MissingCardCommandsException.class, () -> factory.createCard(exchanges));
	}

	@Test
	public void testOneChainFromThreeExchangesIsMissingCommands() {
		Mts7ApduExchanges exchanges = Mts7ApduExchanges.newBuilder()
				.withExchange(SELECT_BOB_COMMAND, SELECT_APPLICATION_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, SELECT_APPLICATION_RESPONSE_FIRST_PART)
				.withExchange(GET_RESPONSE_SHORT_COMMAND, SELECT_APPLICATION_RESPONSE_SECOND_PART)
				.build();

		assertThrows(MissingCardCommandsException.class, () -> factory.createCard(exchanges));
	}
}
