package no.entur.abt.bob.mts7.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.core.exception.KeyPairInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.exception.TrustChainInvalidCardMts7Exception;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7CardIssuer;

/**
 * The card factories with an emulated card, which is read into payloads as a device and a backend do: without hex strings, and with a challenge which is
 * random.
 */

public class EmulatedMts7CardFactoryTest {

	private static EmulatedMts7CardIssuer issuer;
	private static ParticipantPublicKeys keys;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		keys = ParticipantPublicKeys.newBuilder().withParticipant(issuer.toParticipantMetadata()).build();
	}

	private static Mts7ApduPayloads read(EmulatedMts7Card card) throws Exception {
		return new Mts7ApduPayloadsFactory().createCard(card.read());
	}

	@Test
	public void testValidCard() throws Exception {
		Mts7CardResources resources = Mts7CardResources.newBuilder(issuer).withParticipantId(36).build();
		Mts7ApduPayloads payloads = read(EmulatedMts7Card.newBuilder(resources).build());

		Mts7Card card = new VerifyMts7CardFactory(keys).create(payloads);
		assertTrue(card.isVerifiedPrivateKeyPresent());
		assertTrue(card.isVerifiedTrustChain());
		assertEquals(36, card.getParticipantIdentifier());

		Mts7Card keyPairOnly = new VerifyKeyPairMts7CardFactory().create(payloads);
		assertTrue(keyPairOnly.isVerifiedPrivateKeyPresent());
	}

	@Test
	public void testForgedCard() throws Exception {
		Mts7CardResources resources = Mts7CardResources.newBuilder(issuer).withSigner(issuer.impostor()).build();
		Mts7ApduPayloads payloads = read(EmulatedMts7Card.newBuilder(resources).build());

		assertThrows(TrustChainInvalidCardMts7Exception.class, () -> new VerifyMts7CardFactory(keys).create(payloads));
		// its key pair is fine
		assertTrue(new VerifyKeyPairMts7CardFactory().create(payloads).isVerifiedPrivateKeyPresent());
	}

	@Test
	public void testClonedCard() throws Exception {
		Mts7CardResources resources = Mts7CardResources.newBuilder(issuer).build();
		Mts7ApduPayloads payloads = read(EmulatedMts7Card.newBuilder(resources).withInternalAuthenticate(authenticate -> authenticate.cloned()).build());

		assertThrows(KeyPairInvalidCardMts7Exception.class, () -> new VerifyMts7CardFactory(keys).create(payloads));
		assertThrows(KeyPairInvalidCardMts7Exception.class, () -> new VerifyKeyPairMts7CardFactory().create(payloads));
	}
}
