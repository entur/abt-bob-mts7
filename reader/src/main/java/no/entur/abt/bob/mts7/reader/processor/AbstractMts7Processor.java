package no.entur.abt.bob.mts7.reader.processor;

import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception;
import no.entur.abt.bob.mts7.core.Mts7ApduPayloadsFactory;
import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.core.CardCertificate;
import no.entur.abt.bob.mts7.core.Mts7CardEnricher;
import no.entur.abt.bob.mts7.core.Mts7CardVerifier;
import no.entur.abt.bob.mts7.core.VerifiedCardCertificate;
import no.entur.abt.bob.mts7.core.exception.MalformedCardCommandException;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;

/**
 * Base class for processors: the part which is about running alongside the card reader, i.e. receiving what the reader gets from the card on one thread, and
 * processing it on another.
 *
 * <p>
 * A processor is for a single card, so it must not be reused. The methods which receive the input from the card, {@linkplain #close()} and the methods which
 * wait for the result can be called from any thread, any number of times. The processing itself is done by {@linkplain #run()} (which is called by the executor
 * when the processor is started, or by a thread which waits for the result without a timeout, if the processor is closed before the executor got to it), and
 * reads the input in the order in which it is needed, so the card reader can give the processor its input as soon as it has it.
 *
 * <p>
 * The processing waits for input from the card, so it needs a thread to itself while it does: an executor which cannot run all of the processors which are
 * started at the same time (a bounded pool, or one which runs the task on the calling thread) will make them wait for each other.
 *
 * <p>
 * The executor is always provided by the application, which owns it and so is the one to shut it down; nothing in this library creates an executor or a thread
 * of its own. As a processor stops waiting for the card after {@linkplain #DEFAULT_MAX_LIFETIME_MILLIS}, its thread is never blocked for much longer than that,
 * but the threads of the executor are not daemon threads unless the application makes them so.
 *
 * <p>
 * The processing reports a problem on the card side by throwing an {@linkplain InvalidCardMts7Exception} (or a subclass) from {@linkplain #process()}, which
 * {@linkplain #waitForVerify(long)} then throws as it is, and so with a problem with the reader ({@linkplain ReaderMts7Exception}). A problem with the verifier
 * is an {@linkplain no.entur.abt.bob.mts7.api.exception.VerifierMts7Exception} (or a subclass), which {@linkplain #waitForVerify(long)} throws as the cause of an
 * {@linkplain ExecutionException}, as it does anything else, such as a {@linkplain java.util.concurrent.RejectedExecutionException} if the executor did not run
 * the processor, or a {@linkplain RuntimeException} or an {@linkplain Error}, which is a bug.
 */

public abstract class AbstractMts7Processor implements Mts7Processor {

	/**
	 * For how long the processing waits for the input from the card, counted from when it starts. The card has to be read within this time, no matter whether
	 * somebody ever closes the processor, so that it cannot be left waiting for input which never arrives.
	 */

	public static final long DEFAULT_MAX_LIFETIME_MILLIS = 60 * 1000;

	// log as the processor which is running
	private final Logger logger = LoggerFactory.getLogger(getClass());

	protected volatile boolean close;

	protected final Object inputMonitor = new Object();
	protected final Object outputMonitor = new Object();

	// written under the input monitor, and volatile so that they can be read without it afterwards
	protected volatile byte[] selectApplicationResponsePayload;
	protected volatile byte[] getDataResponsePayload;
	protected volatile byte[] applicationRelatedDataPayload;

	/**
	 * The command and the response of one call of {@linkplain #onInternalAuthenticate(byte[], byte[])}. They are kept together, so that the command of one call
	 * is never verified against the response of another.
	 */

	static final class InternalAuthenticate {

		final byte[] command;
		final byte[] response;

		InternalAuthenticate(byte[] command, byte[] response) {
			this.command = command;
			this.response = response;
		}
	}

	volatile InternalAuthenticate internalAuthenticate;

	// never null, so that waitForVerify(..) can report on a processor which did not get any input. Only modify it using updateResult(..)
	protected final Mts7Card result = new Mts7Card();
	private final Object resultLock = new Object();

	protected volatile String iccKeyAlgorithm;

	private final Executor executor;

	// guarded by the input monitor
	private boolean started;

	// whether a thread has taken the processing to run it: the executor, or, if the processor was closed before the executor got to it, a thread which waits
	// for the result without a timeout. Once taken, the processing finishes promptly if closed
	private final AtomicBoolean taken = new AtomicBoolean();

	// why the input stopped before the card was completely read, if it did
	private volatile String incompleteReason;

	// guarded by the output monitor
	private boolean processed;

	// when the processing is done (successfully or not), also if it never was started. Counted down under the input monitor, or by finish(), which also wakes
	// those who wait for it there
	private final CountDownLatch finished = new CountDownLatch(1);

	private volatile long deadline;

	// why the processing failed, or null if it did not (yet). Set before the processing is finished
	private volatile Throwable failure;

	/**
	 * Constructor.
	 *
	 * @param executor executor for running the processing. It belongs to the caller, who must shut it down when it is no longer needed; the processor does not
	 */

	protected AbstractMts7Processor(Executor executor) {
		this.executor = Objects.requireNonNull(executor, "executor");
	}

	@Override
	public void onGetData(byte[] responsePayload) {
		synchronized (inputMonitor) {
			this.getDataResponsePayload = responsePayload;

			inputMonitor.notifyAll();
		}
	}

	@Override
	public void onApplicationRelatedData(byte[] responsePayload) {
		synchronized (inputMonitor) {
			this.applicationRelatedDataPayload = responsePayload;
			inputMonitor.notifyAll();
		}
	}

	@Override
	public void onSelectApplication(byte[] responsePayload) {
		synchronized (inputMonitor) {
			this.selectApplicationResponsePayload = responsePayload;

			inputMonitor.notifyAll();
		}
	}

	@Override
	public void onInternalAuthenticate(byte[] commandPayload, byte[] responsePayload) {
		synchronized (inputMonitor) {
			this.internalAuthenticate = new InternalAuthenticate(commandPayload, responsePayload);

			inputMonitor.notifyAll();
		}
	}

	/**
	 * Start processing. Does nothing if the processor already is started, or closed.
	 */

	@Override
	public void start() {
		synchronized (inputMonitor) {
			if (started || close) {
				return;
			}
			started = true;
		}

		try {
			executor.execute(this);
		} catch (RuntimeException e) {
			// not running, and never will: a problem with the verifier
			taken.set(true);
			failure = e;
			close();
			finish();

			throw e;
		}
	}

	/**
	 * Stop processing, and do not wait for more input. Does nothing if the processor already is closed. The result which has been produced so far is still
	 * available.
	 */

	@Override
	public void close() {
		synchronized (inputMonitor) {
			this.close = true;

			inputMonitor.notifyAll();

			if (!started) {
				// nothing will ever run, so nobody should wait for it
				finished.countDown();
			}
		}

		// those waiting for the algorithm
		synchronized (outputMonitor) {
			outputMonitor.notifyAll();
		}
	}

	/**
	 * Wait for the algorithm of the key of the card to be known.
	 *
	 * @param timeout time to wait in milliseconds, or zero to wait until the algorithm is known or the processor is closed or has finished
	 * @return the algorithm, or null if it is not known (yet)
	 * @throws InterruptedException if interrupted while waiting
	 */

	@Override
	public String waitForAlgorithm(long timeout) throws InterruptedException {
		if (timeout < 0) {
			throw new IllegalArgumentException("timeout must not be negative");
		}
		synchronized (outputMonitor) {
			long until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeout);

			while (iccKeyAlgorithm == null && !processed && !close) {
				if (timeout > 0) {
					long remaining = until - System.nanoTime();
					if (remaining <= 0) {
						break;
					}
					TimeUnit.NANOSECONDS.timedWait(outputMonitor, remaining);
				} else {
					outputMonitor.wait();
				}
			}
			return iccKeyAlgorithm;
		}
	}

	/**
	 * Wait for the processing to finish, and return the card if it was verified. The processing is waited for also if the processor is closed, as it then
	 * finishes promptly: it stops waiting for input, but verifies what it has. If the processor is closed, and the executor has not yet begun the processing, a
	 * thread which waits without a timeout runs it, so that the result does not depend on when the executor gets to it. With a timeout, it only waits, so that
	 * it does not wait for longer than that.
	 *
	 * @param timeout time to wait in milliseconds, or zero to wait until the processing is finished
	 * @return the verified card
	 * @throws InterruptedException     if interrupted while waiting
	 * @throws InvalidCardMts7Exception if the card is not valid, or could not be verified (a problem on the card side)
	 * @throws ReaderMts7Exception      if the input is not as a reader following MTS7 provides it, or the card was not completely read, as the processor was
	 *                                  closed or the card was not read in time ({@linkplain MissingCardCommandsException}) (a problem with the reader)
	 * @throws TimeoutException         if the processing did not finish within the timeout (nobody is to blame; try again, or wait longer)
	 * @throws ExecutionException       if the processing failed because of a problem with the verifier, which is the cause: an
	 *                                  {@linkplain no.entur.abt.bob.mts7.api.exception.VerifierMts7Exception} (or a subclass), or anything else (see above)
	 * @throws IllegalStateException    if the processor was never started
	 */

	@Override
	public Mts7Card waitForVerify(long timeout)
			throws InterruptedException, InvalidCardMts7Exception, ReaderMts7Exception, TimeoutException, ExecutionException {
		Mts7Card card = awaitResult(timeout);

		// the processing sets this last, when the card has passed all of its checks
		if (card.isVerifiedPrivateKeyPresent()) {
			return card;
		}

		Throwable failure = this.failure;
		if (failure instanceof InvalidCardMts7Exception) {
			throw (InvalidCardMts7Exception) failure;
		}
		if (failure instanceof ReaderMts7Exception) {
			throw (ReaderMts7Exception) failure;
		}
		if (failure != null) {
			throw new ExecutionException("Unable to process the card", failure);
		}

		boolean started;
		boolean close;
		synchronized (inputMonitor) {
			started = this.started;
			close = this.close;
		}
		if (!started) {
			if (close) {
				// closed before it was started, so it never will read the card
				throw new MissingCardCommandsException("The processor was closed before the card was read");
			}
			throw new IllegalStateException("The processor was not started");
		}
		// also if closed: a processing which has begun is not finished yet, and may well verify the card
		throw new TimeoutException("The card was not processed within " + timeout + " ms");
	}

	/**
	 * Wait for the processing to finish, unless it never started. Without a timeout, if the processor is closed, and the executor has not yet begun the
	 * processing, run it here: it then finishes promptly, with the input which is already there. With a timeout, only wait, so that the processing cannot make
	 * the wait longer than that.
	 *
	 * @param timeout time to wait in milliseconds, or zero to wait until the processing is finished
	 * @return the card; if the processing is not finished then a snapshot of it, which will not change
	 * @throws InterruptedException if interrupted while waiting
	 */

	protected Mts7Card awaitResult(long timeout) throws InterruptedException {
		if (timeout > 0) {
			boolean started;
			synchronized (inputMonitor) {
				started = this.started;
			}
			if (started) {
				finished.await(timeout, TimeUnit.MILLISECONDS);
			}
		} else if (awaitFinishedOrRunnable()) {
			// does nothing if the executor (or another thread which waits) has taken the processing meanwhile; then it finishes promptly, as it is closed
			run();

			finished.await();
		}

		if (finished.getCount() == 0) {
			// nobody will modify it anymore
			return result;
		}

		synchronized (resultLock) {
			return new Mts7Card(result);
		}
	}

	/**
	 * Wait until the processing is finished, or this thread can run it: the processor is closed, so that the processing finishes promptly, and the executor has
	 * not begun it. Closing the processor wakes this thread, so it does not matter whether it was closed before or after this thread began to wait.
	 *
	 * @return true if this thread can run the processing, false if it is finished, or was never started
	 * @throws InterruptedException if interrupted while waiting
	 */

	private boolean awaitFinishedOrRunnable() throws InterruptedException {
		synchronized (inputMonitor) {
			while (started && finished.getCount() > 0) {
				if (close && !taken.get()) {
					return true;
				}
				inputMonitor.wait();
			}
			return false;
		}
	}

	/**
	 * The processing is finished, or never will be: release those who wait for it, also those which wait on the input monitor, as they may be about to run the
	 * processing themselves.
	 */

	private void finish() {
		synchronized (inputMonitor) {
			finished.countDown();

			inputMonitor.notifyAll();
		}
	}

	/**
	 * A change of the result, which may find that the card is not valid.
	 */

	@FunctionalInterface
	protected interface ResultUpdate {
		void accept(Mts7Card card) throws InvalidCardMts7Exception, ReaderMts7Exception;
	}

	/**
	 * Modify the result.
	 *
	 * @param update the change
	 * @throws InvalidCardMts7Exception if the change finds that the card is not valid (a problem on the card side)
	 * @throws ReaderMts7Exception      if the change finds that the input is not as a reader following MTS7 provides it (a problem with the reader)
	 */

	protected void updateResult(ResultUpdate update) throws InvalidCardMts7Exception, ReaderMts7Exception {
		synchronized (resultLock) {
			update.accept(result);
		}
	}

	protected void setIccKeyAlgorithm(String iccKeyAlgorithm) {
		synchronized (outputMonitor) {
			this.iccKeyAlgorithm = iccKeyAlgorithm;

			outputMonitor.notifyAll();
		}
	}

	/**
	 * Wait for input from the card.
	 *
	 * @param available true when the input is available
	 * @return true if the input is available (also if the processor was closed after it arrived), false if the processor was closed or the card was not read in
	 *         time before it arrived, i.e. if there is no point in going on
	 * @throws InterruptedException if interrupted while waiting
	 */

	protected boolean awaitInput(BooleanSupplier available) throws InterruptedException {
		synchronized (inputMonitor) {
			while (!close && !available.getAsBoolean()) {
				long remaining = deadline - System.nanoTime();
				if (remaining <= 0) {
					logger.info("Giving up waiting for input from the card");
					incompleteReason = "The card was not completely read within " + getMaxLifetimeMillis() + " ms";

					return false;
				}
				TimeUnit.NANOSECONDS.timedWait(inputMonitor, remaining);
			}

			// once closed, do not wait for more input, but go on with input which is already there
			if (available.getAsBoolean()) {
				return true;
			}
			logger.info("Closing processor");
			incompleteReason = "The processor was closed before the card was completely read";
			return false;
		}
	}

	/**
	 * Take the card through the checks of a verifier, each when the response for it has arrived from the card: its certificate, from the Mobile Ticket Bundle,
	 * then its signature of the challenge, then its application-related data. The checks and their order are those of {@linkplain Mts7CardVerifier}, as for a
	 * card which is verified once it is read; what is here is the waiting.
	 * <p>
	 * The card is checked as far as it can be before a problem with the reader is reported, so that a card which is not valid is to blame for that, whatever
	 * else it did: the application-related data is read last.
	 *
	 * @param verifier the verifier
	 * @throws Exception if the card is not valid, the input is not as a reader following MTS7 provides it, or the card could not be verified
	 */

	protected void verify(Mts7CardVerifier verifier) throws Exception {
		if (!awaitInput(() -> getDataResponsePayload != null)) {
			// the card was not completely read, but what was read of it may already show that it is not valid
			checkIncomplete(verifier.getEnricher());
			return;
		}

		CardCertificate certificate = verifier.parse(getDataResponsePayload);

		// The algorithm of the card is known from here, before its certificate is verified, so that the reader can go on with the challenge meanwhile.
		setIccKeyAlgorithm(certificate.getTokenAlgorithm());

		VerifiedCardCertificate verified = verifier.verify(certificate);
		if (verified.isTrustChainVerified()) {
			logger.info("Verified ICC trust chain");
		}
		updateResult(verified::apply);

		logger.info("Processed 'get (next) data' response");

		// most of the waiting is here
		if (!awaitInput(this::isInternalAuthenticateAvailable)) {
			checkIncomplete(verifier.getEnricher());
			return;
		}

		// the command and the response of the same call
		InternalAuthenticate input = internalAuthenticate;

		// the only time-critical part of the logic here, and not while the result is locked
		verifier.verifyPrivateKey(verified, input.command, input.response);
		logger.info("Verified ICC private key");

		if (!awaitApplicationRelatedData()) {
			checkIncomplete(verifier.getEnricher());
			return;
		}
		byte[] selectApplicationResponse = selectApplicationResponsePayload;
		byte[] applicationRelatedData = applicationRelatedDataPayload;
		updateResult(card -> verifier.complete(card, verified, selectApplicationResponse, applicationRelatedData));

		logger.info("Processed 'select application' response");
		logger.info("Processed 'internal authenticate' response");
	}

	/**
	 * Wait for the application-related data (6E): the select application response, and, as a card need not return it there (MTS7 section 4.1.1), GET DATA of
	 * it, which the reader then sends before GET (NEXT) DATA of the MTB. So this waits for that, or for GET (NEXT) DATA of the MTB, after which nothing more
	 * of it will come.
	 *
	 * @return true if it is there, false if the input stopped (the processor was closed, or the card was not read in time)
	 * @throws InterruptedException if interrupted while waiting
	 */

	private boolean awaitApplicationRelatedData() throws InterruptedException {
		return awaitInput(() -> selectApplicationResponsePayload != null && (applicationRelatedDataPayload != null || getDataResponsePayload != null));
	}

	/**
	 * Enrich the card with its application-related data (6E): from the select application response, or, as a card need not return it there (MTS7 section
	 * 4.1.1), from GET DATA of it, which the reader then sends before GET (NEXT) DATA of the MTB. So this waits for that, or for GET (NEXT) DATA of the MTB,
	 * after which nothing more of it will come.
	 *
	 * @param enricher the enricher
	 * @return true if the card was enriched, false if the input stopped (the processor was closed, or the card was not read in time)
	 * @throws InterruptedException     if interrupted while waiting
	 * @throws InvalidCardMts7Exception if the application-related data of the card is malformed or has no valid application identifier, or the select
	 *                                  application response is malformed and there is no response to GET DATA of it (a problem on the card side)
	 * @throws ReaderMts7Exception      if the reader did not retrieve the application-related data (a problem with the reader)
	 */

	protected boolean enrich(Mts7CardEnricher enricher) throws InterruptedException, InvalidCardMts7Exception, ReaderMts7Exception {
		if (!awaitApplicationRelatedData()) {
			checkIncomplete(enricher);
			return false;
		}
		byte[] selectApplicationResponse = selectApplicationResponsePayload;
		byte[] applicationRelatedData = applicationRelatedDataPayload;
		updateResult(card -> enricher.enrich(card, selectApplicationResponse, applicationRelatedData));
		return true;
	}

	/**
	 * The input stopped before the card was completely read. What was read of its application-related data may already show that the card is not valid, and
	 * then the card is to blame for that, rather than the reader for not reading the rest (see {@linkplain Mts7CardEnricher#checkIncomplete}).
	 *
	 * @param enricher the enricher
	 * @throws InvalidCardMts7Exception if what was read of the application-related data shows that the card is not valid (a problem on the card side)
	 */

	protected void checkIncomplete(Mts7CardEnricher enricher) throws InvalidCardMts7Exception {
		// the reader sends GET DATA of the application-related data, if it does, before GET (NEXT) DATA of the MTB. So look at that first, as more input may
		// still arrive.
		boolean getDataMayFollow = getDataResponsePayload == null;

		enricher.checkIncomplete(selectApplicationResponsePayload, applicationRelatedDataPayload, getDataMayFollow);
	}

	/**
	 * Check the challenge of internal authenticate, before the response of the card to it, as a card may well reject another challenge.
	 *
	 * @param challenge the challenge
	 * @throws MalformedCardCommandException if it is not a SHA-256 hash (MTS7 section 4.1.4) (a problem with the reader)
	 */

	protected static void checkChallenge(byte[] challenge) throws MalformedCardCommandException {
		if (challenge == null || challenge.length != Mts7ApduPayloadsFactory.CHALLENGE_LENGTH) {
			throw new MalformedCardCommandException("Challenge for internal authenticate of " + (challenge == null ? 0 : challenge.length) + " bytes, not "
					+ Mts7ApduPayloadsFactory.CHALLENGE_LENGTH);
		}
	}

	/**
	 * @return true if the input of internal authenticate (command and response) is available
	 */

	boolean isInternalAuthenticateAvailable() {
		InternalAuthenticate input = internalAuthenticate;

		return input != null && input.response != null;
	}

	protected long getMaxLifetimeMillis() {
		return DEFAULT_MAX_LIFETIME_MILLIS;
	}

	/**
	 * Process the input from the card, as it arrives. Use {@linkplain #awaitInput(BooleanSupplier)} for waiting for the input, and
	 * {@linkplain #updateResult(ResultUpdate)} to modify the result. Set {@linkplain Mts7Card#setVerifiedPrivateKeyPresent(boolean)} last, and only when the
	 * card has passed all of the checks.
	 *
	 * @throws InvalidCardMts7Exception if the card is not valid, or could not be verified (a problem on the card side)
	 * @throws Exception                if the processing failed because of a problem with the verifier: an
	 *                                  {@linkplain no.entur.abt.bob.mts7.api.exception.VerifierMts7Exception} (or a subclass)
	 */

	protected abstract void process() throws Exception;

	@Override
	public void run() {
		if (!taken.compareAndSet(false, true)) {
			// run by another thread, or never to run
			return;
		}
		deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(getMaxLifetimeMillis());
		try {
			process();

			boolean verified;
			synchronized (resultLock) {
				verified = result.isVerifiedPrivateKeyPresent();
			}
			if (!verified) {
				// the input stopped: not the fault of the card
				String reason = incompleteReason;
				failure = new MissingCardCommandsException(reason != null ? reason : "The card was not completely read");
			}
		} catch (InvalidCardMts7Exception e) {
			logger.info("Invalid card: {}", e.getMessage());

			failure = e;
		} catch (ReaderMts7Exception e) {
			logger.info("Input not as from a reader following MTS7: {}", e.getMessage());

			failure = e;
		} catch (InterruptedException e) {
			// for example when the executor is shut down: a problem with the verifier
			Thread.currentThread().interrupt();

			failure = e;
		} catch (Exception e) {
			// handed over to the thread which waits for the result
			logger.warn("Unable to process the card", e);

			failure = e;
		} catch (Error e) {
			// so too, as the thread which waits for the result would otherwise wait for one which never comes
			logger.error("Unable to process the card", e);

			failure = e;
		} finally {
			// notify result waiters
			synchronized (outputMonitor) {
				processed = true;

				outputMonitor.notifyAll();
			}
			finish();
		}
	}

}
