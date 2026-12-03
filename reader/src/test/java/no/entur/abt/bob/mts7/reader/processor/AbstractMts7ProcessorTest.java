package no.entur.abt.bob.mts7.reader.processor;

import static no.entur.abt.bob.mts7.emulator.assertions.Mts7CardAssertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.Mts7Card;
import no.entur.abt.bob.mts7.core.exception.MissingCardCommandsException;
import no.entur.abt.bob.mts7.test.util.ConcurrentRunner;

public class AbstractMts7ProcessorTest {

	private static class Probe extends AbstractMts7Processor {

		Probe() {
			super(new Executor() {
				@Override
				public void execute(Runnable command) {
					throw new IllegalStateException("not used");
				}
			});
		}

		@Override
		protected void process() {
		}

		@Override
		public Mts7Card waitForVerify(long timeout) {
			return null;
		}
	}

	// a processor whose processing takes its time, as when verifying a signature
	private static class Slow extends AbstractMts7Processor {

		final CountDownLatch begun = new CountDownLatch(1);
		final CountDownLatch go = new CountDownLatch(1);

		Slow() {
			super(command -> {
				Thread thread = new Thread(command);
				thread.setDaemon(true);
				thread.start();
			});
		}

		@Override
		protected void process() throws Exception {
			begun.countDown();
			go.await();
			updateResult(card -> card.setVerifiedPrivateKeyPresent(true));
		}
	}

	// a processor whose processing fails with an Error
	private static class Failing extends AbstractMts7Processor {

		Failing(Executor executor) {
			super(executor);
		}

		@Override
		protected void process() {
			throw new StackOverflowError();
		}
	}

	@Test
	public void testErrorIsHandedOverToTheThreadWhichWaits() throws Exception {
		// on a thread of the executor; otherwise it would wait for a result which never comes
		Failing processor = new Failing(command -> {
			Thread thread = new Thread(command);
			thread.setDaemon(true);
			thread.start();
		});
		processor.start();

		ExecutionException e = assertThrows(ExecutionException.class, () -> processor.waitForVerify(5000));
		assertInstanceOf(StackOverflowError.class, e.getCause());

		// and on the thread which waits, as the executor has not got to it
		List<Runnable> queued = new ArrayList<>();
		Failing closed = new Failing(queued::add);
		closed.start();
		closed.close();

		e = assertThrows(ExecutionException.class, () -> closed.waitForVerify(0));
		assertInstanceOf(StackOverflowError.class, e.getCause());
	}

	@Test
	public void testTimeoutOfClosedProcessorWhichIsStillProcessingIsNotReaderProblem() throws Exception {
		Slow processor = new Slow();
		processor.start();
		assertTrue(processor.begun.await(5, TimeUnit.SECONDS));

		try {
			processor.close();

			// nobody is to blame for a processing which has begun and is not finished yet
			assertThrows(TimeoutException.class, () -> processor.waitForVerify(50));
		} finally {
			processor.go.countDown();
		}
		assertThat(processor.waitForVerify(5000)).hasVerifiedKeyPair();
	}

	@Test
	public void testClosedBeforeStartIsReaderProblem() throws Exception {
		Slow processor = new Slow();
		processor.close();

		assertThrows(MissingCardCommandsException.class, () -> processor.waitForVerify(50));
		assertThrows(IllegalStateException.class, () -> new Slow().waitForVerify(50));
	}

	@Test
	public void testCommandAndResponseOfInternalAuthenticateBelongTogether() throws Exception {
		Probe processor = new Probe();

		byte[] commandA = new byte[] { 1 };
		byte[] responseA = new byte[] { 1, 1 };
		byte[] commandB = new byte[] { 2 };
		byte[] responseB = new byte[] { 2, 2 };

		AtomicBoolean done = new AtomicBoolean();

		// somebody (or several) keep giving the processor input, and the processor must never see the command of one call with the response of another
		Thread writer = new Thread(() -> {
			while (!done.get()) {
				processor.onInternalAuthenticate(commandA, responseA);
				processor.onInternalAuthenticate(commandB, responseB);
			}
		});
		writer.setDaemon(true);
		writer.start();

		try {
			List<Throwable> failures = ConcurrentRunner.run(2, 200000, (thread, iteration) -> {
				AbstractMts7Processor.InternalAuthenticate input = processor.internalAuthenticate;
				if (input == null) {
					return;
				}
				if (input.command == commandA) {
					assertSame(responseA, input.response);
				} else {
					assertSame(commandB, input.command);
					assertSame(responseB, input.response);
				}
			});

			assertEquals(0, failures.size(), "Unexpected failures: " + failures.size());
		} finally {
			done.set(true);
			writer.join(5000);
		}
		assertNotNull(processor.internalAuthenticate);
	}

}
