package no.entur.abt.bob.mts7.test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.ByteBuffer;

import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardException;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

import org.junit.jupiter.api.Test;

public class ExternalReaderCardTest {

	/**
	 * A channel to a card which responds with the same to every command, or which does not respond. The card itself (the second argument of
	 * {@linkplain ExternalReaderCard}) is not used for sending commands, so the tests do not have one.
	 */

	private static class RespondingCardChannel extends CardChannel {

		private final byte[] response;

		/**
		 * @param response the response, or null for a card which does not respond
		 */

		public RespondingCardChannel(byte[] response) {
			this.response = response;
		}

		@Override
		public int transmit(ByteBuffer command, ByteBuffer output) throws CardException {
			if (response == null) {
				throw new CardException("Tag was lost");
			}
			output.put(response);
			return response.length;
		}

		@Override
		public ResponseAPDU transmit(CommandAPDU command) throws CardException {
			throw new UnsupportedOperationException();
		}

		@Override
		public Card getCard() {
			throw new UnsupportedOperationException();
		}

		@Override
		public int getChannelNumber() {
			return 0;
		}

		@Override
		public void close() throws CardException {
		}
	}

	@Test
	public void testResponse() throws Exception {
		byte[] command = { 0x00, (byte) 0xCA, 0x00, 0x6E, 0x00 };
		byte[] response = { 0x6E, 0x00, (byte) 0x90, 0x00 };
		CardChannel channel = new RespondingCardChannel(response);
		ExternalReaderCard card = new ExternalReaderCard(channel, null);

		byte[] result = card.transceive(command);

		assertThat(result).isEqualTo(response);
	}

	@Test
	public void testResponseOfMoreThanAKilobyte() throws Exception {
		// as the MTB of a card with an RSA key, which is returned in one response with extended length
		byte[] command = { 0x00, (byte) 0xCC, 0x7F, 0x21, 0x00, 0x00, 0x00 };
		byte[] response = new byte[1500];
		for (int i = 0; i < response.length; i++) {
			response[i] = (byte) i;
		}
		CardChannel channel = new RespondingCardChannel(response);
		ExternalReaderCard card = new ExternalReaderCard(channel, null);

		byte[] result = card.transceive(command);

		assertThat(result).isEqualTo(response);
	}

	@Test
	public void testLongestResponse() throws Exception {
		// 65536 bytes of data and the status word
		byte[] command = { 0x00, (byte) 0xCC, 0x7F, 0x21, 0x00, 0x00, 0x00 };
		byte[] response = new byte[65538];
		response[65536] = (byte) 0x90;
		CardChannel channel = new RespondingCardChannel(response);
		ExternalReaderCard card = new ExternalReaderCard(channel, null);

		byte[] result = card.transceive(command);

		assertThat(result).isEqualTo(response);
	}

	@Test
	public void testCardWhichDoesNotRespond() throws Exception {
		byte[] command = { 0x00, (byte) 0xCA, 0x00, 0x6E, 0x00 };
		CardChannel channel = new RespondingCardChannel(null);
		ExternalReaderCard card = new ExternalReaderCard(channel, null);

		assertThatThrownBy(() -> card.transceive(command)).isInstanceOf(IOException.class);
	}

}
