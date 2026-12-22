package no.entur.abt.bob.mts7.simple.bulk.reader;

/**
 * A command of a bulk message (see {@linkplain Mts7BulkExchange}), and optionally the status which the card is expected to respond with. If the card responds
 * with another status, the commands after this one are not to be sent.
 * <p>
 * The status is the status word of the response (SW1 and SW2) as a number, such as <code>0x9000</code> for success. A card reader which is sent the message as
 * data, such as over MQTT, is sent the status with the command. One which is reached from the code can use {@linkplain #isExpected(byte[])}.
 */

public final class Mts7BulkCommand {

	private static final int ANY_STATUS = -1;

	private final byte[] command;
	private final int expectedStatus;

	/**
	 * A command without an expected status: the one after it is to be sent whatever the card responds with.
	 *
	 * @param command the command APDU, as the card is to be sent it
	 */

	public Mts7BulkCommand(byte[] command) {
		this.command = command;
		this.expectedStatus = ANY_STATUS;
	}

	/**
	 * @param command        the command APDU, as the card is to be sent it
	 * @param expectedStatus the status word which the card is expected to respond with, such as <code>0x9000</code>
	 * @throws IllegalArgumentException if the status is not one of two bytes
	 */

	public Mts7BulkCommand(byte[] command, int expectedStatus) {
		if (expectedStatus < 0 || expectedStatus > 0xFFFF) {
			throw new IllegalArgumentException("Expected a status word of two bytes, got " + Integer.toHexString(expectedStatus));
		}
		this.command = command;
		this.expectedStatus = expectedStatus;
	}

	/**
	 * @return the command APDU, as the card is to be sent it
	 */

	public byte[] getCommand() {
		return command;
	}

	/**
	 * @return true if the commands after this one are only to be sent if the card responds with the expected status
	 */

	public boolean hasExpectedStatus() {
		return expectedStatus != ANY_STATUS;
	}

	/**
	 * @return the status word which the card is expected to respond with
	 * @throws IllegalStateException if there is none (see {@linkplain #hasExpectedStatus()})
	 */

	public int getExpectedStatus() {
		if (!hasExpectedStatus()) {
			throw new IllegalStateException("The command has no expected status");
		}
		return expectedStatus;
	}

	/**
	 * Whether the commands after this one are to be sent, when the card has responded to it.
	 *
	 * @param response the response, with its status word
	 * @return true if the status is the expected one, or there is none; false if it is another, or the response has no status word
	 */

	public boolean isExpected(byte[] response) {
		if (!hasExpectedStatus()) {
			return true;
		}
		if (response == null || response.length < 2) {
			return false;
		}
		int status = (response[response.length - 2] & 0xFF) << 8 | response[response.length - 1] & 0xFF;
		return status == expectedStatus;
	}
}
