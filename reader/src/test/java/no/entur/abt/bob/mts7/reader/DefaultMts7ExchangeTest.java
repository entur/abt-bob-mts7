package no.entur.abt.bob.mts7.reader;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;
import no.entur.abt.bob.mts7.reader.processor.Mts7Processor;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;
import no.entur.abt.bob.mts7.simple.api.Mts7ApduExchanges;
import no.entur.abt.bob.mts7.simple.reader.DefaultMts7Exchange;
import no.entur.abt.bob.mts7.simple.reader.Mts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.simple.reader.Mts7Exchange;

public class DefaultMts7ExchangeTest {

	@Test
	public void testDefaultMts7ExchangeCapturesTagIdOnceAndHonorsSetTagId() {
		byte[] originalTagId = new byte[] { 0x01, 0x02, 0x03, 0x04 };
		byte[] replacementTagId = new byte[] { 0x05, 0x06, 0x07, 0x08 };
		AtomicInteger tagIdCalls = new AtomicInteger();

		Mts7Exchange delegate = new Mts7Exchange() {

			@Override
			public byte[] getTagId() {
				tagIdCalls.incrementAndGet();
				return originalTagId;
			}

			@Override
			public byte[] transceive(byte[] command) {
				return new byte[] { (byte) 0x90, 0x00 };
			}
		};

		DefaultMts7Exchange exchange = new DefaultMts7Exchange(delegate);

		assertArrayEquals(originalTagId, exchange.getTagId());
		assertArrayEquals(originalTagId, exchange.getTagId());
		assertEquals(1, tagIdCalls.get());

		exchange.setTagId(replacementTagId);
		assertArrayEquals(replacementTagId, exchange.getTagId());
		assertEquals(1, tagIdCalls.get());
	}

	@Test
	public void testExchangesFactoryReturnsPlainExchangesDetachedFromDelegate() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1));
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).withRandom(EmulatedMts7CardIssuer.random(2)).build();
		byte[] tagId = new byte[] { 0x11, 0x22, 0x33, 0x44 };
		AtomicBoolean closed = new AtomicBoolean(false);

		Mts7Exchange delegate = new Mts7Exchange() {

			@Override
			public byte[] getTagId() {
				if (closed.get()) {
					throw new IllegalStateException("delegate already closed");
				}
				return tagId;
			}

			@Override
			public byte[] transceive(byte[] command) throws IOException {
				return card.transceive(command);
			}
		};

		Mts7ApduExchanges exchanges = new Mts7ApduExchangesFactory().createCard(delegate, null);
		closed.set(true);

		assertSame(Mts7ApduExchanges.class, exchanges.getClass());
		assertFalse(exchanges instanceof Mts7Exchange);
		assertArrayEquals(tagId, exchanges.getTagId());
		assertFalse(exchanges.getExchanges().isEmpty());

		byte[] updated = new byte[] { 0x0A, 0x0B };
		exchanges.setTagId(updated);
		assertArrayEquals(updated, exchanges.getTagId());
	}

	@Test
	public void testProcessorExchangesFactoryReturnsPlainExchangesDetachedFromDelegate() throws Exception {
		EmulatedMts7CardIssuer issuer = EmulatedMts7CardIssuer.ec(10, "10:1", EmulatedMts7CardIssuer.random(1));
		EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer).withRandom(EmulatedMts7CardIssuer.random(2)).build();
		ParticipantPublicKeys keys = ParticipantPublicKeys.newBuilder().withParticipant(issuer.toParticipantMetadata()).build();
		byte[] tagId = new byte[] { 0x44, 0x33, 0x22, 0x11 };
		AtomicBoolean closed = new AtomicBoolean(false);

		Mts7Exchange delegate = new Mts7Exchange() {

			@Override
			public byte[] getTagId() {
				if (closed.get()) {
					throw new IllegalStateException("delegate already closed");
				}
				return tagId;
			}

			@Override
			public byte[] transceive(byte[] command) throws IOException {
				return card.transceive(command);
			}
		};

		VerifyTrustChainMts7ProcessorFactory processorFactory = VerifyTrustChainMts7ProcessorFactory.newBuilder()
				.withParticipantPublicKeys(keys)
				.withExecutor(Runnable::run)
				.build();

		Mts7Processor processor = processorFactory.create();
		Mts7ApduExchanges exchanges = new ProcessorMts7ApduExchangesFactory().create(delegate, processor, null);
		closed.set(true);

		assertSame(Mts7ApduExchanges.class, exchanges.getClass());
		assertFalse(exchanges instanceof Mts7Exchange);
		assertArrayEquals(tagId, exchanges.getTagId());
		assertFalse(exchanges.getExchanges().isEmpty());

		byte[] updated = new byte[] { 0x0C, 0x0D };
		exchanges.setTagId(updated);
		assertArrayEquals(updated, exchanges.getTagId());
	}

}
