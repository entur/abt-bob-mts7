package no.entur.abt.bob.mts7.test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.nio.ByteBuffer;

import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardException;

import org.junit.jupiter.api.Test;

public class ExternalReaderCardTest {

	@Test
	public void testResponse() throws Exception {
		byte[] command = { 0x00, (byte) 0xCA, 0x00, 0x6E, 0x00 };
		byte[] response = { 0x6E, 0x00, (byte) 0x90, 0x00 };
		CardChannel channel = mock(CardChannel.class);
		when(channel.transmit(any(ByteBuffer.class), any(ByteBuffer.class))).thenAnswer(invocation -> {
			ByteBuffer output = invocation.getArgument(1);
			output.put(response);
			return response.length;
		});
		ExternalReaderCard card = new ExternalReaderCard(channel, mock(Card.class));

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
		CardChannel channel = mock(CardChannel.class);
		when(channel.transmit(any(ByteBuffer.class), any(ByteBuffer.class))).thenAnswer(invocation -> {
			ByteBuffer output = invocation.getArgument(1);
			output.put(response);
			return response.length;
		});
		ExternalReaderCard card = new ExternalReaderCard(channel, mock(Card.class));

		byte[] result = card.transceive(command);

		assertThat(result).isEqualTo(response);
	}

	@Test
	public void testLongestResponse() throws Exception {
		// 65536 bytes of data and the status word
		byte[] command = { 0x00, (byte) 0xCC, 0x7F, 0x21, 0x00, 0x00, 0x00 };
		byte[] response = new byte[65538];
		response[65536] = (byte) 0x90;
		CardChannel channel = mock(CardChannel.class);
		when(channel.transmit(any(ByteBuffer.class), any(ByteBuffer.class))).thenAnswer(invocation -> {
			ByteBuffer output = invocation.getArgument(1);
			output.put(response);
			return response.length;
		});
		ExternalReaderCard card = new ExternalReaderCard(channel, mock(Card.class));

		byte[] result = card.transceive(command);

		assertThat(result).isEqualTo(response);
	}

	@Test
	public void testCardWhichDoesNotRespond() throws Exception {
		byte[] command = { 0x00, (byte) 0xCA, 0x00, 0x6E, 0x00 };
		CardChannel channel = mock(CardChannel.class);
		when(channel.transmit(any(ByteBuffer.class), any(ByteBuffer.class))).thenThrow(new CardException("Tag was lost"));
		ExternalReaderCard card = new ExternalReaderCard(channel, mock(Card.class));

		assertThatThrownBy(() -> card.transceive(command)).isInstanceOf(IOException.class);
	}

}
