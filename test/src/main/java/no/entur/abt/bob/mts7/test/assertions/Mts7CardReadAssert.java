package no.entur.abt.bob.mts7.test.assertions;

import java.io.IOException;

import org.assertj.core.api.AbstractThrowableAssert;

import no.entur.abt.bob.mts7.api.exception.InvalidCardMts7Exception;
import no.entur.abt.bob.mts7.api.exception.ReaderMts7Exception;
import no.entur.abt.bob.mts7.test.emulator.EmulatedMts7Card;

/**
 * Assertions on how reading and verifying a card went, when the card was not verified: who is to blame. What was thrown is the subject, so the assertions
 * on an exception, such as on its message, can follow.
 */

public class Mts7CardReadAssert extends AbstractThrowableAssert<Mts7CardReadAssert, Throwable> {

	public Mts7CardReadAssert(Throwable actual) {
		super(actual, Mts7CardReadAssert.class);
	}

	/**
	 * The card is to blame, with exactly this exception, and not a subclass of it.
	 *
	 * @param expected the problem on the card side
	 * @return this
	 */

	public Mts7CardReadAssert blamesTheCardWith(Class<? extends InvalidCardMts7Exception> expected) {
		if (actual == null) {
			failWithMessage("Expected the card to be to blame with %s, but nothing was thrown", expected.getSimpleName());
		}
		if (actual.getClass() != expected) {
			failWithMessage("Expected the card to be to blame with %s, but got %s", expected.getSimpleName(), actual);
		}
		return this;
	}

	/**
	 * The card or the reader is to blame, with an exception of the class which is named, and never the verifier.
	 *
	 * @param expected the simple name of the class of the exception
	 * @return this
	 */

	public Mts7CardReadAssert blamesTheCardOrTheReaderWith(String expected) {
		if (actual == null) {
			failWithMessage("Expected %s, but nothing was thrown", expected);
		}
		if (!actual.getClass().getSimpleName().equals(expected)) {
			failWithMessage("Expected %s, but got %s", expected, actual);
		}
		if (!(actual instanceof InvalidCardMts7Exception || actual instanceof ReaderMts7Exception)) {
			failWithMessage("Expected a problem on the card side or with the reader, but got %s", actual);
		}
		return this;
	}

	/**
	 * The card stopped responding: the reader cannot tell it from a card which was taken away, so nobody is to blame.
	 *
	 * @return this
	 */

	public Mts7CardReadAssert isLost() {
		if (!isLost(actual)) {
			failWithMessage("Expected the card to have stopped responding, but got %s", actual);
		}
		return this;
	}

	/**
	 * The card is to blame for what was read of it, although it then stopped responding: what the reader got from that is suppressed.
	 *
	 * @return this
	 */

	public Mts7CardReadAssert hasSuppressedLost() {
		isNotNull();
		Throwable[] suppressed = actual.getSuppressed();
		if (suppressed.length != 1 || !isLost(suppressed[0])) {
			failWithMessage("Expected %s to suppress that the card stopped responding, but it suppresses %s", actual, java.util.Arrays.toString(suppressed));
		}
		return this;
	}

	private static boolean isLost(Throwable e) {
		return e != null && e.getClass() == IOException.class && EmulatedMts7Card.LOST_MESSAGE.equals(e.getMessage());
	}
}
