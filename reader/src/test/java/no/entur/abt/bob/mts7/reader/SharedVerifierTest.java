package no.entur.abt.bob.mts7.reader;

import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception;
import no.entur.abt.bob.mts7.core.Mts7CardEnricher;
import no.entur.abt.bob.mts7.core.Mts7CardVerifier;
import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.core.VerifyKeyPairMts7CardFactory;
import no.entur.abt.bob.mts7.core.VerifyMts7CardFactory;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.reader.processor.Mts7Processor;
import no.entur.abt.bob.mts7.reader.processor.VerifyKeyPairMts7Processor;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7Processor;

/**
 * A processor with the checks of a card factory: the verifier of the factory is shared with the processor.
 */

public class SharedVerifierTest {

	private static EmulatedMts7CardIssuer issuer;
	private static ParticipantPublicKeys keys;
	private static ExecutorService executor;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		keys = ParticipantPublicKeys.newBuilder()
				.withParticipants(EmulatedMts7CardIssuer.toParticipantMetadata(issuer))
				.build();
		executor = Executors.newCachedThreadPool();
	}

	@AfterAll
	public static void shutdown() {
		executor.shutdownNow();
	}

	@Test
	public void testProcessorWithTheVerifierOfACardFactoryWhichVerifiesTheTrustChain() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		VerifyMts7CardFactory factory = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withRevokedCards(RevokedCards.notChecked())
				.build();
		Mts7Processor processor = new VerifyTrustChainMts7Processor(factory.getVerifier(), executor);

		Mts7Card verified = EmulatedMts7CardVerifiers.process(processor, card).waitForVerify(0);

		assertThat(verified).isVerified();
	}

	@Test
	public void testProcessorWithTheVerifierOfACardFactoryWhichVerifiesTheKeyPairOnly() throws Exception {
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		VerifyKeyPairMts7CardFactory factory = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked());
		Mts7Processor processor = new VerifyKeyPairMts7Processor(factory.getVerifier(), executor);

		Mts7Card verified = EmulatedMts7CardVerifiers.process(processor, card).waitForVerify(0);

		assertThat(verified)
				.hasVerifiedKeyPair()
				.hasNotVerifiedTrustChain();
	}

	@Test
	public void testProcessorOfTheTrustChainWithAVerifierOfTheKeyPairOnly() throws Exception {
		// not by mistake: the processor would say that it verifies the trust chain, and not do it
		Mts7CardVerifier verifier = new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).getVerifier();

		assertThrows(IllegalArgumentException.class, () -> new VerifyTrustChainMts7Processor(verifier, executor));
	}

	@Test
	public void testProcessorOfTheKeyPairOnlyWithAVerifierOfTheTrustChain() throws Exception {
		Mts7CardVerifier verifier = VerifyMts7CardFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withRevokedCards(RevokedCards.notChecked())
				.build()
				.getVerifier();

		assertThrows(IllegalArgumentException.class, () -> new VerifyKeyPairMts7Processor(verifier, executor));
	}

	@Test
	public void testProcessorWhichEnrichesTheCardItself() throws Exception {
		// a subclass which has its own way with the application-related data is still asked
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).build();
		AtomicInteger enriched = new AtomicInteger();
		Mts7Processor processor = new VerifyKeyPairMts7Processor(new VerifyKeyPairMts7CardFactory(RevokedCards.notChecked()).getVerifier(), executor) {

			@Override
			protected boolean enrich(Mts7CardEnricher enricher) throws InterruptedException, InvalidCardMts7Exception, ReaderMts7Exception {
				enriched.incrementAndGet();
				return super.enrich(enricher);
			}
		};

		Mts7Card verified = EmulatedMts7CardVerifiers.process(processor, card).waitForVerify(0);

		assertThat(verified).hasVerifiedKeyPair();
		assertEquals(1, enriched.get());
	}

}
