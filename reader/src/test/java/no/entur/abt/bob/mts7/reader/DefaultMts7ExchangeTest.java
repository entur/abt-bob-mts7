package no.entur.abt.bob.mts7.reader;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.reader.processor.Mts7Processor;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;

public class DefaultMts7ExchangeTest {

	@Test
	public void testExchangesFactoryReturnsPlainExchangesDetachedFromDelegate() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1));
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).withRandom(EmulatedMts7CardIssuer.random(2)).build();

		Mts7ApduExchanges exchanges = new Mts7ApduExchangesFactory().createCard(card, null);

		// not the recording exchange, which would keep the card (an IsoDep on Android) and could still send commands to it
		assertSame(Mts7ApduExchanges.class, exchanges.getClass());
		assertEquals(card.getCommands().size(), exchanges.getExchanges().size());
	}

	@Test
	public void testProcessorExchangesFactoryReturnsPlainExchangesDetachedFromDelegate() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1));
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).withRandom(EmulatedMts7CardIssuer.random(2)).build();
		ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder().withParticipant(issuer.toParticipantMetadata()).build();

		VerifyTrustChainMts7ProcessorFactory processorFactory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(Runnable::run)
				.withRevokedCards(RevokedCards.notChecked())
				.build();

		Mts7Processor processor = processorFactory.create();
		Mts7ApduExchanges exchanges = new ProcessorMts7ApduExchangesFactory().create(card, processor, null);

		assertSame(Mts7ApduExchanges.class, exchanges.getClass());
		assertEquals(card.getCommands().size(), exchanges.getExchanges().size());
	}

}
