package no.entur.abt.bob.mts7.test.reader;

import java.security.SecureRandom;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Supplier;

import no.entur.abt.bob.mts7.core.Mts7Card;
import no.entur.abt.bob.mts7.core.VerifyMts7CardFactory;
import no.entur.abt.bob.mts7.core.pki.ParticipantPublicKeys;
import no.entur.abt.bob.mts7.reader.InFlightMts7Card;
import no.entur.abt.bob.mts7.reader.InFlightMts7CardFactory;
import no.entur.abt.bob.mts7.reader.ProcessorMts7ApduExchangesFactory;
import no.entur.abt.bob.mts7.reader.processor.Mts7Processor;
import no.entur.abt.bob.mts7.reader.processor.VerifyTrustChainMts7ProcessorFactory;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;

/**
 * Reads and verifies emulated cards in both of the ways which the library offers, with the trust chain: on the backend, where everything is read first and
 * then verified, and on the device, where the card is verified while it is read. Each read has a challenge which is random.
 *
 * <pre>
 * EmulatedMts7CardVerifier verifier = new EmulatedMts7CardVerifier(keys);
 *
 * verifier.assertThatCard(() -&gt; EmulatedMts7Card.newBuilder(issuer)
 * 		.withInternalAuthenticate(authenticate -&gt; authenticate.cloned())
 * 		.build())
 * 		.blamesTheCardWith(KeyPairInvalidCardMts7Exception.class);
 * </pre>
 *
 * The processors of the device run on threads of the verifier, which are stopped by {@linkplain #close()}.
 */

public class EmulatedMts7CardVerifier implements AutoCloseable {

	private final ParticipantPublicKeys keys;
	private final ExecutorService executor;

	/**
	 * @param keys the issuer keys of the verifier
	 */

	public EmulatedMts7CardVerifier(ParticipantPublicKeys keys) {
		this.keys = keys;
		this.executor = Executors.newCachedThreadPool(runnable -> {
			Thread thread = new Thread(runnable, "mts7-processor");
			// not keeping the JVM alive if a test goes wrong
			thread.setDaemon(true);
			return thread;
		});
	}

	/**
	 * Assertions on a card which is read and verified on the backend and on the device. A card is read once, so the card is created for each.
	 *
	 * @param card creates the card
	 * @return the assertions
	 */

	public ReadBothWaysAssert assertThatCard(Supplier<EmulatedMts7Card> card) {
		return new ReadBothWaysAssert(card, this);
	}

	/**
	 * Read everything of a card, as a reader does, then verify it, as a backend does.
	 *
	 * @param card the card
	 * @return the verified card
	 * @throws Exception if the card could not be read, or is not verified
	 */

	public Mts7Card verifyOnBackend(EmulatedMts7Card card) throws Exception {
		return new VerifyMts7CardFactory(keys).create(card.read());
	}

	/**
	 * Verify a card while it is read, as a device does.
	 *
	 * @param card the card
	 * @return the verified card
	 * @throws Exception if the card could not be read, or is not verified. A problem with the verifier is the cause of an
	 *                   {@linkplain ExecutionException}, and is thrown without it.
	 */

	public Mts7Card verifyOnDevice(EmulatedMts7Card card) throws Exception {
		InFlightMts7CardFactory factory = new InFlightMts7CardFactory(new VerifyTrustChainMts7ProcessorFactory(keys, executor), new SecureRandom());
		try {
			InFlightMts7Card inFlight = factory.create(card, null);
			try {
				return inFlight.getMts7Card(5000);
			} finally {
				inFlight.close();
			}
		} catch (ExecutionException e) {
			if (e.getCause() instanceof Exception) {
				throw (Exception) e.getCause();
			}
			throw e;
		}
	}

	/**
	 * Read a card, giving a processor what is read as it is read, and then have the processor verify it, here and now.
	 *
	 * @param processor the processor, which is not started
	 * @param card      the card
	 * @return the processor, for its verdict ({@linkplain Mts7Processor#waitForVerify(long)})
	 * @throws Exception if the card could not be read
	 */

	public static Mts7Processor process(Mts7Processor processor, EmulatedMts7Card card) throws Exception {
		new ProcessorMts7ApduExchangesFactory(new SecureRandom()).create(card, processor, null);
		processor.run();
		return processor;
	}

	/**
	 * @return the issuer keys of the verifier
	 */

	public ParticipantPublicKeys getKeys() {
		return keys;
	}

	/**
	 * @return where the processors of the device run, also for processors of your own
	 */

	public ExecutorService getExecutor() {
		return executor;
	}

	/**
	 * Stop the threads of the processors.
	 */

	@Override
	public void close() {
		executor.shutdownNow();
	}
}
