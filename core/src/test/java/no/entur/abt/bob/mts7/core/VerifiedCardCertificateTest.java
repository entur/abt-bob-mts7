package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;

/**
 * What a verified certificate notes on a card, also on a card which something was noted on before.
 */

public class VerifiedCardCertificateTest {

	private static EmulatedMts7CardIssuer issuer;
	private static ParticipantPublicKeys keys;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		keys = ParticipantPublicKeys.newBuilder()
				.withParticipants(EmulatedMts7CardIssuer.toParticipantMetadata(issuer))
				.build();
	}

	@Test
	public void testCertificateWhoseTrustChainIsVerified() throws Exception {
		EmulatedMts7Card emulated = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7CardVerifier verifier = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.build()
				.getVerifier();
		VerifiedCardCertificate certificate = verifier.verify(verifier.parse(emulated.getResources().getMobileTicketBundle()));
		Mts7Card card = new Mts7Card();

		certificate.apply(card);

		assertTrue(card.isVerifiedTrustChain());
		assertFalse(card.isVerifiedPrivateKeyPresent());
		assertArrayEquals(emulated.getResources().getThumbprint(), card.getThumbprint());
	}

	@Test
	public void testCertificateWhoseTrustChainIsNotVerifiedOnACardWhichWasVerified() throws Exception {
		// what was noted on the card before does not make this certificate any more verified
		EmulatedMts7Card emulated = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7CardVerifier verifier = new VerifyKeyPairMts7CardFactory().getVerifier();
		VerifiedCardCertificate certificate = verifier.verify(verifier.parse(emulated.getResources().getMobileTicketBundle()));
		Mts7Card card = new Mts7Card();
		card.setVerifiedTrustChain(true);
		card.setVerifiedPrivateKeyPresent(true);

		certificate.apply(card);

		assertFalse(card.isVerifiedTrustChain());
		assertFalse(card.isVerifiedPrivateKeyPresent());
	}

	@Test
	public void testThumbprintOfTheCardIsNotThatOfTheCertificate() throws Exception {
		// a card hands out its thumbprint as it is, and changing it there does not change the certificate
		EmulatedMts7Card emulated = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7CardVerifier verifier = new VerifyKeyPairMts7CardFactory().getVerifier();
		VerifiedCardCertificate certificate = verifier.verify(verifier.parse(emulated.getResources().getMobileTicketBundle()));
		Mts7Card card = new Mts7Card();
		certificate.apply(card);

		card.getThumbprint()[0] ^= 1;

		assertArrayEquals(emulated.getResources().getThumbprint(), certificate.getThumbprint());
	}

}
