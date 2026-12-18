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
 * What a message means, as the side which holds the card does it (see {@linkplain Mts7BulkExchange}).
 */

public class Mts7BulkExchangeTest {

	private static final byte[] A = hexStringToByteArray("00CC7F2100");
	private static final byte[] B = hexStringToByteArray("00C0000000");
	private static final byte[] C = hexStringToByteArray("0088000020");

	/** A card which answers with the next of the responses, and has been sent the commands which are in the list. */

	private static final class Card implements Mts7Exchange {

		private final List<byte[]> responses;
		private final List<String> sent = new ArrayList<>();

		private Card(String... responses) {
			this.responses = new ArrayList<>();
			for (String response : responses) {
				this.responses.add(hexStringToByteArray(response));
			}
		}

		@Override
		public byte[] transceive(byte[] data) throws IOException {
			sent.add(toHexString(data));
			return responses.remove(0);
		}
	}

	private static List<String> hex(List<byte[]> responses) {
		List<String> hex = new ArrayList<>();
		for (byte[] response : responses) {
			hex.add(toHexString(response));
		}
		return hex;
	}

	@Test
	public void testCommandsAreSentInOrderAndEachResponseIsReturned() throws Exception {
		Card card = new Card("0102039000", "9000", "AABB9000");

		List<byte[]> responses = Mts7BulkExchange.over(card)
				.transceive(Arrays.asList(Mts7BulkInstruction.of(A, "9000"), Mts7BulkInstruction.of(B), Mts7BulkInstruction.of(C, "9000")));

		assertThat(card.sent).containsExactly(toHexString(A), toHexString(B), toHexString(C));
		assertThat(hex(responses)).containsExactly("0102039000", "9000", "AABB9000");
	}

	@Test
	public void testMessageStopsAtTheFirstResponseWhichIsNotAccepted() throws Exception {
		Card card = new Card("010261FF", "6A88", "AABB9000");

		List<byte[]> responses = Mts7BulkExchange.over(card)
				.transceive(Arrays.asList(Mts7BulkInstruction.of(A, "9000", "61XX"), Mts7BulkInstruction.of(B, "9000"), Mts7BulkInstruction.of(C, "9000")));

		// the response which stopped it is the last, and the command after it was not sent
		assertThat(card.sent).containsExactly(toHexString(A), toHexString(B));
		assertThat(hex(responses)).containsExactly("010261FF", "6A88");
	}

	@Test
	public void testCommandWithoutPatternsNeverStops() throws Exception {
		Card card = new Card("6A88", "6F00", "9000");

		List<byte[]> responses = Mts7BulkExchange.over(card).transceive(Arrays.asList(Mts7BulkInstruction.of(A), Mts7BulkInstruction.of(B), Mts7BulkInstruction.of(C)));

		assertThat(hex(responses)).containsExactly("6A88", "6F00", "9000");
	}

	@Test
	public void testFirstCommandIsAlwaysSent() throws Exception {
		Card card = new Card("6A88");

		List<byte[]> responses = Mts7BulkExchange.over(card).transceive(Arrays.asList(Mts7BulkInstruction.of(A, "9000"), Mts7BulkInstruction.of(B)));

		assertThat(hex(responses)).containsExactly("6A88");
	}

	@Test
	public void testResponseWithoutStatusWordStopsAMessageWhichChecksIt() throws Exception {
		Card card = new Card("90", "9000");

		List<byte[]> responses = Mts7BulkExchange.over(card).transceive(Arrays.asList(Mts7BulkInstruction.of(A, "9000"), Mts7BulkInstruction.of(B)));

		assertThat(hex(responses)).containsExactly("90");
	}

	@Test
	public void testCardWhichCannotBeReachedIsAnIOException() {
		Mts7Exchange gone = data -> {
			throw new IOException("The card is gone");
		};

		IOException e = assertThrows(IOException.class, () -> Mts7BulkExchange.over(gone).transceive(Arrays.asList(Mts7BulkInstruction.of(A))));

		assertEquals("The card is gone", e.getMessage());
	}

	@Test
	public void testExtendedLengthIsThatOfTheCard() {
		assertFalse(Mts7BulkExchange.over(data -> data).isExtendedLengthSupported());
		assertTrue(Mts7BulkExchange.over(Mts7Exchange.withExtendedLength(data -> data, true)).isExtendedLengthSupported());
	}

	@Test
	public void testWithExtendedLength() throws Exception {
		Mts7BulkExchange exchange = instructions -> Arrays.asList(new byte[] { (byte) 0x90, 0x00 });

		assertFalse(exchange.isExtendedLengthSupported());
		assertTrue(Mts7BulkExchange.withExtendedLength(exchange, true).isExtendedLengthSupported());
		assertFalse(Mts7BulkExchange.withExtendedLength(exchange, false).isExtendedLengthSupported());
		assertThat(hex(Mts7BulkExchange.withExtendedLength(exchange, true).transceive(Arrays.asList(Mts7BulkInstruction.of(A))))).containsExactly("9000");
	}
}
