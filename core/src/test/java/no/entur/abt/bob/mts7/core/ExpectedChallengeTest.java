package no.entur.abt.bob.mts7.core;

import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.UnexpectedChallengeException;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchange;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;

/**
 * A server which makes the challenge for a reader which is not trusted.
 */

public class ExpectedChallengeTest {

	private final byte[] challenge = challenge(1);
	private final byte[] otherChallenge = challenge(2);

	private EmulatedMts7Card card;
	private VerifyMts7CardFactory factory;

	@BeforeEach
	public void createCard() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		card = EmulatedMts7Card.newBuilder(issuer).build();
		factory = new VerifyMts7CardFactory(ParticipantPublicKeys.newBuilder().withParticipant(issuer.toParticipantMetadata()).build());
	}

	@Test
	public void testCardWhichSignedTheChallengeIsVerified() throws Exception {
		assertThat(factory.create(read(challenge), challenge)).isVerified();
	}

	@Test
	public void testRecordedReadIsRefused() throws Exception {
		Mts7ApduExchanges recorded = read(otherChallenge);

		assertThrows(UnexpectedChallengeException.class, () -> factory.create(recorded, challenge));
	}

	@Test
	public void testRecordedSignatureWithTheExpectedChallengeIsRefused() throws Exception {
		// the challenge is right, but it is not the one which the card signed
		List<Mts7ApduExchange> expected = read(challenge).getExchanges();
		List<Mts7ApduExchange> recorded = read(otherChallenge).getExchanges();
		int last = expected.size() - 1;
		List<Mts7ApduExchange> forged = new ArrayList<>(expected.subList(0, last));
		forged.add(new Mts7ApduExchange(expected.get(last).getCommand(), recorded.get(last).getResponse()));

		assertThrows(KeyPairInvalidCardMts7Exception.class, () -> factory.create(exchanges(forged), challenge));
	}

	@Test
	public void testTheChallengeOfTheSignatureWhichIsVerifiedCounts() throws Exception {
		// the expected challenge in a command which the card rejected, and then a recorded signature
		List<Mts7ApduExchange> recorded = read(otherChallenge).getExchanges();
		List<Mts7ApduExchange> expected = read(challenge).getExchanges();
		int last = recorded.size() - 1;
		List<Mts7ApduExchange> forged = new ArrayList<>(recorded);
		forged.add(last, new Mts7ApduExchange(expected.get(last).getCommand(), new byte[] { 0x69, (byte) 0x85 }));

		assertThrows(UnexpectedChallengeException.class, () -> factory.create(exchanges(forged), challenge));
	}

	@Test
	public void testExpectedChallengeIsRequired() throws Exception {
		Mts7ApduExchanges exchanges = read(challenge);

		assertThrows(IllegalArgumentException.class, () -> factory.create(exchanges, null));
		assertThrows(IllegalArgumentException.class, () -> factory.create(exchanges, new byte[0]));
	}

	@Test
	public void testReaderRefusesAChallengeOfAnotherLength() {
		assertThrows(IllegalArgumentException.class, () -> read(new byte[31]));
	}

	private Mts7ApduExchanges read(byte[] challenge) throws Exception {
		return new Mts7ApduExchangesFactory().createCard(card.copy(), null, challenge);
	}

	private static Mts7ApduExchanges exchanges(List<Mts7ApduExchange> exchanges) {
		Mts7ApduExchanges.Builder builder = Mts7ApduExchanges.newBuilder();
		for (Mts7ApduExchange exchange : exchanges) {
			builder.withExchange(exchange.getCommand(), exchange.getResponse());
		}
		return builder.build();
	}

	private static byte[] challenge(int value) {
		byte[] challenge = new byte[32];
		Arrays.fill(challenge, (byte) value);
		return challenge;
	}

}
