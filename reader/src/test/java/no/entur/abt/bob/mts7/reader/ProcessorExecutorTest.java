package no.entur.abt.bob.mts7.reader;

import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import static no.entur.abt.bob.mts7.emulator.assertions.EmulatedMts7CardAssertions.assertThatRead;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.security.Provider;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.core.RevokedCards;
import no.entur.abt.bob.mts7.reader.processor.Mts7Processor;
import no.entur.abt.bob.mts7.reader.processor.Mts7ProcessorFactory;
import no.entur.abt.bob.mts7.reader.processor.VerifyKeyPairMts7ProcessorFactory;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;
import no.entur.abt.bob.mts7.test.util.ConcurrentRunner;
import java.security.SecureRandom;

import org.junit.jupiter.api.BeforeAll;

import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7Card;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardIssuer;

/**
 * Test running the processors on an executor provided by the application, i.e. threads which are reused for the next card.
 */

public class ProcessorExecutorTest extends AbstractExecutorTest {

	// the cards are emulated cards of this issuer, whose key the verifier has
	private static EmulatedMts7CardIssuer issuer;
	private static ParticipantPublicKeys keys;

	private ExecutorService pool;

	@BeforeAll
	public static void createIssuer() throws Exception {
		issuer = EmulatedMts7CardIssuer.ec(10, "10:1");
		keys = ParticipantPublicKeys.newBuilder()
				.withParticipant(issuer.toParticipantMetadata())
				.build();
	}

	@AfterEach
	public void shutdown() {
		if (pool != null) {
			pool.shutdownNow();
		}
	}

	private ExecutorService newPool(int threads) {
		AtomicInteger count = new AtomicInteger();
		ThreadFactory threadFactory = r -> {
			Thread thread = new Thread(r, "test-pool-" + count.incrementAndGet());
			thread.setDaemon(true);
			return thread;
		};
		pool = Executors.newFixedThreadPool(threads, threadFactory);
		return pool;
	}

	private static class CountingExecutor implements Executor {

		private final Executor delegate;
		final AtomicInteger tasks = new AtomicInteger();

		CountingExecutor(Executor delegate) {
			this.delegate = delegate;
		}

		@Override
		public void execute(Runnable command) {
			tasks.incrementAndGet();
			delegate.execute(command);
		}
	}

	@Test
	public void testProcessorsRunOnTheExecutor() throws Exception {
		CountingExecutor executor = new CountingExecutor(newPool(3));

		VerifyTrustChainMts7ProcessorFactory processorFactory =
				new VerifyTrustChainMts7ProcessorFactory(keys, (Provider) null, executor, RevokedCards.notChecked());
		InFlightMts7CardFactory factory = new InFlightMts7CardFactory(processorFactory, new SecureRandom());

		// as many readers as there are threads
		List<Throwable> failures = ConcurrentRunner.run(3, 20, (thread, iteration) -> {
			try (InFlightMts7Card inFlightCard = factory.create(EmulatedMts7Card.newBuilder(issuer).build(), null)) {
				Mts7Card card = inFlightCard.getMts7Card(0);

				assertThat(card).isVerified();
			}
		});

		assertEquals(0, failures.size(), "Unexpected failures: " + failures);
		assertEquals(60, executor.tasks.get());
	}

	@Test
	public void testExecutorSharedByFactories() throws Exception {
		// the same executor for both factories, which belongs to the test (see AbstractExecutorTest)
		VerifyKeyPairMts7ProcessorFactory keyPair = new VerifyKeyPairMts7ProcessorFactory(executor, RevokedCards.notChecked());
		VerifyTrustChainMts7ProcessorFactory trustChain = new VerifyTrustChainMts7ProcessorFactory(keys, executor, RevokedCards.notChecked());

		for (Mts7ProcessorFactory processorFactory : Arrays.asList(keyPair, trustChain)) {
			InFlightMts7CardFactory factory = new InFlightMts7CardFactory(processorFactory, new SecureRandom());

			List<Throwable> failures = ConcurrentRunner.run(3, 20, (thread, iteration) -> {
				try (InFlightMts7Card inFlightCard = factory.create(EmulatedMts7Card.newBuilder(issuer).build(), null)) {
					assertThat(inFlightCard.getMts7Card(0)).hasVerifiedKeyPair();
				}
			});

			assertEquals(0, failures.size(), "Unexpected failures: " + failures);
		}
	}

	@Test
	public void testExecutorIsRequired() throws Exception {
		assertThrows(NullPointerException.class, () -> new VerifyKeyPairMts7ProcessorFactory((Executor) null, RevokedCards.notChecked()));
		assertThrows(NullPointerException.class, () -> new VerifyTrustChainMts7ProcessorFactory(keys, (Executor) null, RevokedCards.notChecked()));
	}

	@Test
	public void testThreadIsReusedForTheNextCard() throws Exception {
		ExecutorService single = newPool(1);

		VerifyKeyPairMts7ProcessorFactory processorFactory = new VerifyKeyPairMts7ProcessorFactory((Provider) null, single, RevokedCards.notChecked());
		InFlightMts7CardFactory factory = new InFlightMts7CardFactory(processorFactory, new SecureRandom());

		for (int i = 0; i < 10; i++) {
			try (InFlightMts7Card inFlightCard = factory.create(EmulatedMts7Card.newBuilder(issuer).build(), null)) {
				assertThat(inFlightCard.getMts7Card(0)).as("card " + i).hasVerifiedKeyPair();
			}
		}
	}

	@Test
	public void testClosingDoesNotDisturbTheNextCardOnTheSameThread() throws Exception {
		ExecutorService single = newPool(1);

		VerifyKeyPairMts7ProcessorFactory processorFactory = new VerifyKeyPairMts7ProcessorFactory((Provider) null, single, RevokedCards.notChecked());
		InFlightMts7CardFactory factory = new InFlightMts7CardFactory(processorFactory, new SecureRandom());

		for (int i = 0; i < 10; i++) {
			// a card which is not read to the end, i.e. the processor is stopped while it waits for input
			EmulatedMts7Card card = EmulatedMts7Card.newBuilder(issuer)
					.withGetMobileTicketBundle(mtb -> mtb.lost())
					.build();

			assertThatRead(() -> factory.create(card, null)).isLost();
		}

		// the (only) thread is not interrupted, nor busy
		try (InFlightMts7Card inFlightCard = factory.create(EmulatedMts7Card.newBuilder(issuer).build(), null)) {
			Mts7Card card = assertTimeoutPreemptively(Duration.ofSeconds(10), () -> inFlightCard.getMts7Card(0));

			assertThat(card).hasVerifiedKeyPair();
		}
	}

	@Test
	public void testRejectedByExecutor() throws Exception {
		Executor rejecting = command -> {
			throw new RejectedExecutionException("full");
		};

		VerifyKeyPairMts7ProcessorFactory processorFactory = new VerifyKeyPairMts7ProcessorFactory((Provider) null, rejecting, RevokedCards.notChecked());
		InFlightMts7CardFactory factory = new InFlightMts7CardFactory(processorFactory, new SecureRandom());

		assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
			assertThrows(RejectedExecutionException.class, () -> factory.create(EmulatedMts7Card.newBuilder(issuer).build(), null));
		});

		// a processor which could not be started does not make anyone wait for it
		Mts7Processor processor = processorFactory.create();
		assertThrows(RejectedExecutionException.class, processor::start);

		assertTimeoutPreemptively(Duration.ofSeconds(10), () -> {
			// a problem with the verifier, not on the card side
			ExecutionException e = assertThrows(ExecutionException.class, () -> processor.waitForVerify(0));
			assertInstanceOf(RejectedExecutionException.class, e.getCause());
		});
	}

}
