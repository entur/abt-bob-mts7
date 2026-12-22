package no.entur.abt.bob.mts7.reader;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.exception.UnableToSelectApplicationException;
import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

/**
 * The commands which are sent, recorded and put in exceptions are copies: whoever gets them can change them, without changing what is sent from then on.
 */

public class CommandCopyTest {

	@Test
	public void testChangedCommandsOfExchangesAreNotSentInTheNextRead() throws Exception {
		// A card which returns its responses in parts, so that there are GET RESPONSE commands, and says that they are longer than those to a short Le, so
		// that the commands have an extended Le. The MTB of an RSA card is longer than its parts.
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1));
		KeyPair keyPair = EmulatedMts7CardIssuer.generateRsaKeyPair();
		EmulatedMts7Card first = EmulatedMts7Card.newBuilder(issuer)
				.withRandom(EmulatedMts7CardIssuer.random(2))
				.withKeyPair(keyPair)
				.withMaximumResponseLength(300)
				.build();
		Mts7ApduExchanges firstExchanges = first.read(new Random(3));
		List<String> firstCommands = new ArrayList<>();
		for (Mts7ApduExchange exchange : firstExchanges.getExchanges()) {
			firstCommands.add(ByteArrayHexStringConverter.toHexString(exchange.getCommand()));
		}

		for (Mts7ApduExchange exchange : firstExchanges.getExchanges()) {
			Arrays.fill(exchange.getCommand(), (byte) 0xFF);
		}

		EmulatedMts7Card second = EmulatedMts7Card.newBuilder(issuer)
				.withRandom(EmulatedMts7CardIssuer.random(2))
				.withKeyPair(keyPair)
				.withMaximumResponseLength(300)
				.build();
		Mts7ApduExchanges secondExchanges = second.read(new Random(3));
		List<String> secondCommands = new ArrayList<>();
		for (Mts7ApduExchange exchange : secondExchanges.getExchanges()) {
			secondCommands.add(ByteArrayHexStringConverter.toHexString(exchange.getCommand()));
		}

		assertThat(firstCommands).contains("00CC7F21000000", "00C00000000000");
		assertThat(secondCommands).isEqualTo(firstCommands);
	}

	@Test
	public void testChangedCommandsOfExchangesWithoutExtendedLengthAreNotSentInTheNextRead() throws Exception {
		// the commands with short lengths, which are sent to a card which says that it does not support extended length
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1));
		EmulatedMts7Card first = EmulatedMts7Card.newBuilder(issuer)
				.withRandom(EmulatedMts7CardIssuer.random(2))
				.withExtendedLength(false)
				.withMaximumResponseLength(100)
				.build();
		Mts7ApduExchanges firstExchanges = first.read(new Random(3));
		List<String> firstCommands = new ArrayList<>();
		for (Mts7ApduExchange exchange : firstExchanges.getExchanges()) {
			firstCommands.add(ByteArrayHexStringConverter.toHexString(exchange.getCommand()));
		}

		for (Mts7ApduExchange exchange : firstExchanges.getExchanges()) {
			Arrays.fill(exchange.getCommand(), (byte) 0xFF);
		}

		EmulatedMts7Card second = EmulatedMts7Card.newBuilder(issuer)
				.withRandom(EmulatedMts7CardIssuer.random(2))
				.withExtendedLength(false)
				.withMaximumResponseLength(100)
				.build();
		Mts7ApduExchanges secondExchanges = second.read(new Random(3));
		List<String> secondCommands = new ArrayList<>();
		for (Mts7ApduExchange exchange : secondExchanges.getExchanges()) {
			secondCommands.add(ByteArrayHexStringConverter.toHexString(exchange.getCommand()));
		}

		assertThat(firstCommands).contains("00CC7F2100", "00C0000000").doesNotContain("00CC7F21000000");
		assertThat(secondCommands).isEqualTo(firstCommands);
	}

	@Test
	public void testEachExchangeHasItsOwnCommand() throws Exception {
		// GET RESPONSE is sent several times, and changing one of them does not change the others
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
				.withMaximumResponseLength(100)
				.build();
		List<Mts7ApduExchange> exchanges = card.read().getExchanges();
		List<String> commands = new ArrayList<>();
		for (Mts7ApduExchange exchange : exchanges) {
			commands.add(ByteArrayHexStringConverter.toHexString(exchange.getCommand()));
		}

		for (int i = 0; i < exchanges.size(); i++) {
			Arrays.fill(exchanges.get(i).getCommand(), (byte) 0xFF);

			for (int k = i + 1; k < exchanges.size(); k++) {
				assertThat(ByteArrayHexStringConverter.toHexString(exchanges.get(k).getCommand())).isEqualTo(commands.get(k));
			}
		}
	}

	@Test
	public void testCardWhichChangesTheCommandsWhichItIsGiven() throws Exception {
		// the card, or the reader which it is in, gets the commands as arrays
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1));
		EmulatedMts7Card first = EmulatedMts7Card.newBuilder(issuer)
				.withRandom(EmulatedMts7CardIssuer.random(2))
				.withMaximumResponseLength(100)
				.build();
		Mts7Exchange changing = new Mts7Exchange() {

			@Override
			public byte[] transceive(byte[] command) throws IOException {
				byte[] response = first.transceive(command.clone());
				Arrays.fill(command, (byte) 0xFF);
				return response;
			}
		};
		new Mts7ApduExchangesFactory(new Random(3)).createCard(changing, null);
		List<String> firstCommands = new ArrayList<>();
		for (byte[] command : first.getCommands()) {
			firstCommands.add(ByteArrayHexStringConverter.toHexString(command));
		}

		EmulatedMts7Card second = EmulatedMts7Card.newBuilder(issuer)
				.withRandom(EmulatedMts7CardIssuer.random(2))
				.withMaximumResponseLength(100)
				.build();
		second.read(new Random(3));
		List<String> secondCommands = new ArrayList<>();
		for (byte[] command : second.getCommands()) {
			secondCommands.add(ByteArrayHexStringConverter.toHexString(command));
		}

		assertThat(secondCommands).isEqualTo(firstCommands);
	}

	@Test
	public void testChangedCommandOfExceptionIsNotSentInTheNextRead() throws Exception {
		// a card without the application
		Mts7Exchange other = new Mts7Exchange() {

			@Override
			public byte[] transceive(byte[] command) throws IOException {
				return new byte[] { 0x6A, (byte) 0x82 };
			}
		};
		UnableToSelectApplicationException exception = assertThrows(UnableToSelectApplicationException.class,
				() -> new Mts7ApduExchangesFactory(new Random(3)).createCard(other, null));
		assertThat(ByteArrayHexStringConverter.toHexString(exception.getCommand())).isEqualTo("00A4040006A0000007810100");

		Arrays.fill(exception.getCommand(), (byte) 0xFF);

		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		card.read();

		assertThat(ByteArrayHexStringConverter.toHexString(card.getCommands().get(0))).isEqualTo("00A4040006A0000007810100");
	}

	@Test
	public void testChangedGetDataIsNotSentInTheNextRead() throws Exception {
		// a card whose select application response does not have the application-related data
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).withSelectApplication(select -> select.empty()).build();

		assertSentAgainInTheNextRead(card, "00CA006E00");
	}

	@Test
	public void testChangedGetNextDataAfterARejectedExtendedLeIsNotSentInTheNextRead() throws Exception {
		// a card which says that it returns longer responses, and rejects an extended Le: GET NEXT DATA is sent again with a short Le
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).withExtendedLength(false).withExtendedLengthInformation(1000, 1000).build();

		assertSentAgainInTheNextRead(card, "00CC7F21000000", "00CC7F2100");
	}

	private static void assertSentAgainInTheNextRead(EmulatedMts7Card pristine, String... expected) throws Exception {
		EmulatedMts7Card first = pristine.copy();
		EmulatedMts7Card second = pristine.copy();

		for (Mts7ApduExchange exchange : first.read().getExchanges()) {
			Arrays.fill(exchange.getCommand(), (byte) 0xFF);
		}
		second.read();

		List<String> commands = new ArrayList<>();
		for (byte[] command : second.getCommands()) {
			commands.add(ByteArrayHexStringConverter.toHexString(command));
		}
		assertThat(commands).containsSubsequence(expected);
	}

}
