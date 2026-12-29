package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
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
				.withRevokedCards(RevokedCards.notChecked())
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
		Mts7CardVerifier verifier = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).getVerifier();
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
		Mts7CardVerifier verifier = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).getVerifier();
		VerifiedCardCertificate certificate = verifier.verify(verifier.parse(emulated.getResources().getMobileTicketBundle()));
		Mts7Card card = new Mts7Card();
		certificate.apply(card);

		card.getThumbprint()[0] ^= 1;

		assertArrayEquals(emulated.getResources().getThumbprint(), certificate.getThumbprint());
	}

	// the steps in order: a card is not verified without its signature

	@Test
	public void testLastStepWithoutTheSignature() throws Exception {
		EmulatedMts7Card emulated = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(emulated.read());
		Mts7CardVerifier verifier = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).getVerifier();
		VerifiedCardCertificate certificate = verifier.verify(verifier.parse(payloads.getGetDataOutput()));
		Mts7Card card = new Mts7Card();
		certificate.apply(card);

		assertThrows(IllegalStateException.class, () -> verifier.complete(card, certificate, payloads.getSelectApplicationOutput(), null));

		assertFalse(certificate.isPrivateKeyVerified());
		assertFalse(card.isVerifiedPrivateKeyPresent());
	}

	@Test
	public void testLastStepAfterASignatureWhichIsNotValid() throws Exception {
		EmulatedMts7Card emulated = EmulatedMts7Card.newBuilder(issuer)
				.withInternalAuthenticate(authenticate -> authenticate.cloned())
				.build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(emulated.read());
		Mts7CardVerifier verifier = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).getVerifier();
		VerifiedCardCertificate certificate = verifier.verify(verifier.parse(payloads.getGetDataOutput()));
		Mts7Card card = new Mts7Card();
		certificate.apply(card);
		assertThrows(KeyPairInvalidCardMts7Exception.class,
				() -> verifier.verifyPrivateKey(certificate, payloads.getInternalAuthenticateInput(), payloads.getInternalAuthenticateOutput()));

		assertThrows(IllegalStateException.class, () -> verifier.complete(card, certificate, payloads.getSelectApplicationOutput(), null));

		assertFalse(card.isVerifiedPrivateKeyPresent());
	}

	@Test
	public void testStepsInOrder() throws Exception {
		EmulatedMts7Card emulated = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(emulated.read());
		Mts7CardVerifier verifier = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).getVerifier();
		VerifiedCardCertificate certificate = verifier.verify(verifier.parse(payloads.getGetDataOutput()));
		Mts7Card card = new Mts7Card();
		certificate.apply(card);
		verifier.verifyPrivateKey(certificate, payloads.getInternalAuthenticateInput(), payloads.getInternalAuthenticateOutput());

		verifier.complete(card, certificate, payloads.getSelectApplicationOutput(), null);

		assertTrue(certificate.isPrivateKeyVerified());
		assertTrue(card.isVerifiedPrivateKeyPresent());
	}

	@Test
	public void testLastStepWithoutTheSignatureAndWithoutTheApplicationRelatedData() throws Exception {
		// what is wrong is that the signature is not verified, before anything else
		EmulatedMts7Card emulated = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7CardVerifier verifier = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).getVerifier();
		VerifiedCardCertificate certificate = verifier.verify(verifier.parse(emulated.getResources().getMobileTicketBundle()));
		Mts7Card card = new Mts7Card();

		assertThrows(IllegalStateException.class, () -> verifier.complete(card, certificate, null, null));
	}

	@Test
	public void testLastStepOnACardWithTheCertificateOfAnotherCard() throws Exception {
		// the certificate of another card was noted on the card: what is verified is the card whose signature is verified
		EmulatedMts7Card emulated = EmulatedMts7Card.newBuilder(issuer).build();
		EmulatedMts7Card other = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(emulated.read());
		Mts7CardVerifier verifier = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withRevokedCards(RevokedCards.notChecked())
				.build()
				.getVerifier();
		VerifiedCardCertificate certificate = verifier.verify(verifier.parse(payloads.getGetDataOutput()));
		VerifiedCardCertificate otherCertificate = verifier.verify(verifier.parse(other.getResources().getMobileTicketBundle()));
		Mts7Card card = new Mts7Card();
		otherCertificate.apply(card);
		verifier.verifyPrivateKey(certificate, payloads.getInternalAuthenticateInput(), payloads.getInternalAuthenticateOutput());

		verifier.complete(card, certificate, payloads.getSelectApplicationOutput(), null);

		assertTrue(card.isVerifiedPrivateKeyPresent());
		assertArrayEquals(emulated.getResources().getThumbprint(), card.getThumbprint());
	}

	@Test
	public void testLastStepOnACardWhichTheCertificateWasNotNotedOn() throws Exception {
		EmulatedMts7Card emulated = EmulatedMts7Card.newBuilder(issuer).build();
		Mts7ApduPayloads payloads = new Mts7ApduPayloadsFactory().createCard(emulated.read());
		Mts7CardVerifier verifier = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withRevokedCards(RevokedCards.notChecked())
				.build()
				.getVerifier();
		VerifiedCardCertificate certificate = verifier.verify(verifier.parse(payloads.getGetDataOutput()));
		Mts7Card card = new Mts7Card();
		verifier.verifyPrivateKey(certificate, payloads.getInternalAuthenticateInput(), payloads.getInternalAuthenticateOutput());

		verifier.complete(card, certificate, payloads.getSelectApplicationOutput(), null);

		assertTrue(card.isVerifiedPrivateKeyPresent());
		assertTrue(card.isVerifiedTrustChain());
		assertArrayEquals(emulated.getResources().getThumbprint(), card.getThumbprint());
		assertEquals("10", card.getIssuerIdentifier());
	}

	@Test
	public void testReapplyingCertificateReusesParsedValidityTimestamps() throws Exception {
		EmulatedMts7Card emulated = EmulatedMts7Card.newBuilder(issuer)
				.withNotBefore("20240101T000000Z")
				.withExpires("20301231T235959Z")
				.build();
		Mts7CardVerifier verifier = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withRevokedCards(RevokedCards.notChecked())
				.build()
				.getVerifier();
		VerifiedCardCertificate certificate = verifier.verify(verifier.parse(emulated.getResources().getMobileTicketBundle()));
		Mts7Card first = new Mts7Card();
		Mts7Card second = new Mts7Card();

		certificate.apply(first);
		certificate.apply(second);

		assertEquals(Instant.parse("2024-01-01T00:00:00Z"), first.getNotBefore());
		assertEquals(Instant.parse("2030-12-31T23:59:59Z"), first.getExpires());
		assertSame(first.getNotBefore(), second.getNotBefore());
		assertSame(first.getExpires(), second.getExpires());
		assertEquals(first.getIssuerIdentifier(), second.getIssuerIdentifier());
		assertEquals(first.getIssuerKeyIdentifier(), second.getIssuerKeyIdentifier());
		assertArrayEquals(first.getThumbprint(), second.getThumbprint());
	}

	@Test
	public void testInvalidValidityTimestampIsRejectedOnRepeatedApply() throws Exception {
		EmulatedMts7Card emulated = EmulatedMts7Card.newBuilder(issuer)
				.withNotBefore("not-a-timestamp")
				.build();
		Mts7CardVerifier verifier = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).getVerifier();
		VerifiedCardCertificate certificate = verifier.verify(verifier.parse(emulated.getResources().getMobileTicketBundle()));

		assertThrows(InvalidCardMts7Exception.class, () -> certificate.apply(new Mts7Card()));
		assertThrows(InvalidCardMts7Exception.class, () -> certificate.apply(new Mts7Card()));
	}

}
