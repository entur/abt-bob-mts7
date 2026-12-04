package no.entur.abt.bob.mts7.test.record;

import java.io.IOException;

/**
 * An exception which was thrown when a card was recorded, and which was not an {@linkplain IOException} itself, as it is read from a recording: the name of
 * its class and its message. The class itself is not loaded when a recording is read, so the exception is not what it was, but says what it was.
 */

public class RecordedCardException extends IOException {

	private static final long serialVersionUID = 1L;

	private final String type;

	/**
	 * @param type    the name of the class of the exception which was recorded
	 * @param message the message of the exception which was recorded, or null if it had none
	 */

	public RecordedCardException(String type, String message) {
		super(message);
		this.type = type;
	}

	/**
	 * @return the name of the class of the exception which was recorded
	 */

	public String getType() {
		return type;
	}

	@Override
	public String toString() {
		String message = getMessage();
		return message != null ? type + ": " + message : type;
	}
}
