package no.entur.abt.bob.mts7.emulator;

import java.io.IOException;
import java.util.Arrays;

import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;

/**
 * Returns the response of another handler in parts, using response chaining (61xx and GET RESPONSE), as a card may do with any response (MTS7 section
 * 2.1). If the handler returns its response in parts itself, each of its parts is returned in parts. A response which is neither successful nor says that
 * there is more is returned as it is.
 * <p>
 * Each part is at most as long as the Le of the GET RESPONSE which asks for it (Ne), as with any command, unless the card ignores Le, or assumes one: then a
 * part is as long as for an Le of 00, to any GET RESPONSE, or to one without Le. The first part is the response of the handler to the command, which is up
 * to the handler.
 */

public abstract class InPartsCommandHandler implements CardCommandHandler {

	private final CardCommandHandler handler;
	private final int partLength;
	private final boolean remainingLength;
	private final boolean leIgnored;
	private final boolean leAssumed;

	// the rest of a response of the handler, without the status word
	private byte[] pending;
	private int offset;
	// the status word of that response: success, or that the handler has more
	private byte[] status;

	/**
	 * @param handler    what the card does
	 * @param partLength the maximum number of bytes of data in each response
	 */

	protected InPartsCommandHandler(CardCommandHandler handler, int partLength) {
		this(handler, partLength, true, false);
	}

	/**
	 * @param handler         what the card does
	 * @param partLength      the maximum number of bytes of data in each response
	 * @param remainingLength whether the card says how many bytes are left after a part (61xx), or answers 61 00
	 * @param leIgnored       whether the card returns a part of up to <code>partLength</code> bytes whatever the Le of GET RESPONSE, as for an Le of 00
	 */

	protected InPartsCommandHandler(CardCommandHandler handler, int partLength, boolean remainingLength, boolean leIgnored) {
		this(handler, partLength, remainingLength, leIgnored, false);
	}

	/**
	 * @param handler         what the card does
	 * @param partLength      the maximum number of bytes of data in each response
	 * @param remainingLength whether the card says how many bytes are left after a part (61xx), or answers 61 00
	 * @param leIgnored       whether the card returns a part of up to <code>partLength</code> bytes whatever the Le of GET RESPONSE, as for an Le of 00
	 * @param leAssumed       whether the card returns a part of up to <code>partLength</code> bytes to a GET RESPONSE without Le, as for an Le of 00
	 */

	protected InPartsCommandHandler(CardCommandHandler handler, int partLength, boolean remainingLength, boolean leIgnored, boolean leAssumed) {
		if (partLength < 1) {
			throw new IllegalArgumentException("Expected parts of at least one byte");
		}
		this.handler = handler;
		this.partLength = partLength;
		this.remainingLength = remainingLength;
		this.leIgnored = leIgnored;
		this.leAssumed = leAssumed;
	}

	@Override
	public byte[] command(byte[] command) throws IOException {
		pending = null;
		return inParts(handler.command(command));
	}

	@Override
	public byte[] getResponse(byte[] command) throws IOException {
		if (pending != null) {
			return next(getNe(command));
		}
		// the handler has more itself
		return inParts(handler.getResponse(command));
	}

	private byte[] inParts(byte[] response) {
		int length = response.length - StatusWords.SUCCESS.length;
		if (length <= partLength || !(StatusWords.isSuccess(response) || StatusWords.isMore(response))) {
			return response;
		}
		pending = Arrays.copyOf(response, length);
		offset = 0;
		status = Arrays.copyOfRange(response, length, response.length);
		// the handler has answered the Le of the command
		return next(Integer.MAX_VALUE);
	}

	/**
	 * @param command GET RESPONSE
	 * @return how many bytes it asks for: its Ne, or as for an Le of 00 if the card ignores Le, or assumes it for a command which has none
	 */

	private int getNe(byte[] command) {
		CommandAPDU apdu = new CommandAPDU(command);
		if (leIgnored || (leAssumed && apdu.getNe() == 0)) {
			return apdu.isExtendedLength() ? 65536 : 256;
		}
		return apdu.getNe();
	}

	private byte[] next(int ne) {
		int length = Math.min(Math.min(partLength, ne), pending.length - offset);
		byte[] part = Arrays.copyOfRange(pending, offset, offset + length);
		offset += length;

		int remaining = pending.length - offset;
		if (remaining == 0) {
			// the status word of the handler: if it has more, the next GET RESPONSE is for the handler
			pending = null;
			return StatusWords.append(part, status);
		}
		return StatusWords.append(part, StatusWords.more(remainingLength ? remaining : 0));
	}
}
