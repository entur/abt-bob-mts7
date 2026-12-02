package no.entur.abt.bob.mts7.test.emulator;

import java.io.IOException;

/**
 * A handler which answers with given responses: the first response to the first command, and so on, and the last one to every command after that. The
 * sabotages are made from this.
 * <p>
 * A response of {@linkplain #LOST} is a card which does not respond, and a response of {@linkplain #VALID} is what the valid handler which was given answers.
 */

public abstract class ScriptedCommandHandler implements CardCommandHandler {

	/** The card does not respond: the reader gets an {@linkplain IOException}. */
	protected static final byte[] LOST = {};

	/** The card answers as the valid handler does. */
	protected static final byte[] VALID = {};

	protected static byte[][] responses(byte[]... responses) {
		return responses;
	}

	private final CardCommandHandler valid;
	private final byte[][] commandResponses;
	private final byte[][] getResponseResponses;

	private int commands;
	private int getResponses;

	/**
	 * @param commandResponses the responses to the command of the handler
	 */

	protected ScriptedCommandHandler(byte[]... commandResponses) {
		this(null, commandResponses, null);
	}

	/**
	 * @param valid                what a valid card does, or null if no response is {@linkplain #VALID}
	 * @param commandResponses     the responses to the command of the handler
	 * @param getResponseResponses the responses to GET RESPONSE, or null for those of the valid handler (instruction not supported, if there is none)
	 */

	protected ScriptedCommandHandler(CardCommandHandler valid, byte[][] commandResponses, byte[][] getResponseResponses) {
		this.valid = valid;
		this.commandResponses = commandResponses;
		this.getResponseResponses = getResponseResponses;
	}

	@Override
	public byte[] command(byte[] command) throws IOException {
		byte[] response = commandResponses[Math.min(commands++, commandResponses.length - 1)];
		if (response == VALID) {
			return valid.command(command);
		}
		return respond(response);
	}

	@Override
	public byte[] getResponse(byte[] command) throws IOException {
		if (getResponseResponses == null) {
			return valid != null ? valid.getResponse(command) : CardCommandHandler.super.getResponse(command);
		}
		byte[] response = getResponseResponses[Math.min(getResponses++, getResponseResponses.length - 1)];
		if (response == VALID) {
			return valid.getResponse(command);
		}
		return respond(response);
	}

	private static byte[] respond(byte[] response) throws IOException {
		if (response == LOST) {
			throw new IOException(EmulatedMts7Card.LOST_MESSAGE);
		}
		return response;
	}
}
