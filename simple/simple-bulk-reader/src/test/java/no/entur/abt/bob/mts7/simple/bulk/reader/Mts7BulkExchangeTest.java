package no.entur.abt.bob.mts7.simple.bulk.reader;

import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.hexStringToByteArray;
import static no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter.toHexString;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

/**
 * What a message means, as a card reader which checks the expected status does it (see {@linkplain Mts7BulkExchange}).
 */

public class Mts7BulkExchangeTest {

	private static final String SELECT = "00A4040006A0000007810100";
	private static final String GET_NEXT_DATA = "00CC7F2100";
	private static final String GET_RESPONSE = "00C0000000";
	private static final String INTERNAL_AUTHENTICATE = "0088000020";

	/** A card which answers with the next of the responses, and has been sent the commands which are in the list. */

	private static final class Card implements Mts7Exchange {

		private final List<byte[]> responses = new ArrayList<>();
		private final List<String> sent = new ArrayList<>();

		private Card(String... responses) {
			for (String response : responses) {
				this.responses.add(response != null ? hexStringToByteArray(response) : null);
			}
		}

		@Override
		public byte[] transceive(byte[] data) throws IOException {
			sent.add(toHexString(data));
			return responses.remove(0);
		}
	}

	private static Mts7BulkCommand any(String command) {
		return new Mts7BulkCommand(hexStringToByteArray(command));
	}

	private static Mts7BulkCommand success(String command) {
		return new Mts7BulkCommand(hexStringToByteArray(command), 0x9000);
	}

	private static List<String> transceive(Mts7BulkExchange exchange, Mts7BulkCommand... commands) throws IOException {
		List<String> responses = new ArrayList<>();
		for (byte[] response : exchange.transceive(Arrays.asList(commands))) {
			responses.add(response != null ? toHexString(response) : null);
		}
		return responses;
	}

	private static List<String> transceive(Card card, Mts7BulkCommand... commands) throws IOException {
		return transceive(Mts7BulkExchange.over(card), commands);
	}

	@Test
	public void testCommandsAreSentInOrderAndEachResponseIsReturned() throws Exception {
		Card card = new Card("6F009000", "0102039000", "AABB9000");

		List<String> responses = transceive(card, success(SELECT), success(GET_NEXT_DATA), any(INTERNAL_AUTHENTICATE));

		assertThat(card.sent).containsExactly(SELECT, GET_NEXT_DATA, INTERNAL_AUTHENTICATE);
		assertThat(responses).containsExactly("6F009000", "0102039000", "AABB9000");
	}

	@Test
	public void testStopsAtAResponseWhichIsNotAsExpectedAndReturnsIt() throws Exception {
		// there is more, an error, a warning, the other lengths which a command is to be sent again with, and responses without a status word
		for (String response : new String[] { "01026102", "6A88", "6282", "01026282", "6CF2", "6700", "9001", "90", "", null }) {
			Card card = new Card(response);

			List<String> responses = transceive(card, success(GET_NEXT_DATA), any(INTERNAL_AUTHENTICATE), any(GET_NEXT_DATA));

			assertThat(card.sent).as("sent after " + response).containsExactly(GET_NEXT_DATA);
			assertThat(responses).containsExactly(response);
		}
	}

	@Test
	public void testStopsAtAnyOfTheCommands() throws Exception {
		Card card = new Card("6F009000", "01026102", "03046110");

		List<String> responses = transceive(card, success(SELECT), any(GET_NEXT_DATA), success(GET_RESPONSE), any(INTERNAL_AUTHENTICATE));

		// INTERNAL AUTHENTICATE would cut off the rest
		assertThat(card.sent).containsExactly(SELECT, GET_NEXT_DATA, GET_RESPONSE);
		assertThat(responses).containsExactly("6F009000", "01026102", "03046110");
	}

	@Test
	public void testGoesOnAfterAnyResponseIfNoneIsExpected() throws Exception {
		for (String response : new String[] { "01026102", "6A88", "6700", "90", "", null }) {
			Card card = new Card(response, "039000", "AABB9000");

			List<String> responses = transceive(card, any(GET_NEXT_DATA), success(GET_RESPONSE), any(INTERNAL_AUTHENTICATE));

			assertThat(card.sent).as("sent after " + response).containsExactly(GET_NEXT_DATA, GET_RESPONSE, INTERNAL_AUTHENTICATE);
			assertThat(responses).containsExactly(response, "039000", "AABB9000");
		}
	}

	@Test
	public void testCardWhichCannotBeReachedIsAnIOException() {
		Mts7Exchange gone = data -> {
			throw new IOException("The card is gone");
		};

		IOException e = assertThrows(IOException.class, () -> transceive(Mts7BulkExchange.over(gone), success(GET_NEXT_DATA)));

		assertEquals("The card is gone", e.getMessage());
	}

	@Test
	public void testExtendedLengthIsThatOfTheCard() {
		assertFalse(Mts7BulkExchange.over(data -> data).isExtendedLengthSupported());
		assertTrue(Mts7BulkExchange.over(Mts7Exchange.withExtendedLength(data -> data, true)).isExtendedLengthSupported());
	}

	@Test
	public void testWithExtendedLength() throws Exception {
		Mts7BulkExchange exchange = commands -> Arrays.asList(new byte[] { (byte) 0x90, 0x00 });

		assertFalse(exchange.isExtendedLengthSupported());
		assertTrue(Mts7BulkExchange.withExtendedLength(exchange, true).isExtendedLengthSupported());
		assertFalse(Mts7BulkExchange.withExtendedLength(exchange, false).isExtendedLengthSupported());
		assertThat(transceive(Mts7BulkExchange.withExtendedLength(exchange, true), any(GET_NEXT_DATA))).containsExactly("9000");
	}
}
