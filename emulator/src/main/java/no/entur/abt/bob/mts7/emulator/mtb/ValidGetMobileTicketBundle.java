package no.entur.abt.bob.mts7.emulator.mtb;

import no.entur.abt.bob.mts7.api.apdu.CommandAPDU;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;
import no.entur.abt.bob.mts7.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Valid: the card returns its MTB, in responses of at most its maximum response length (or Ne, if less), and the rest using response chaining (61xx and GET
 * RESPONSE).
 */

public class ValidGetMobileTicketBundle implements GetMobileTicketBundle {

	private final byte[] mtb;
	private final int maximumResponseLength;

	private byte[] current;
	private int offset;

	public ValidGetMobileTicketBundle(EmulatedMts7CardResources resources) {
		this(resources, resources.getMobileTicketBundle());
	}

	/**
	 * A card which returns another MTB than its own, for example one which was changed after it was signed.
	 *
	 * @param resources the resources of the card
	 * @param mtb       the CBOR encoded MTB to return
	 */

	public ValidGetMobileTicketBundle(EmulatedMts7CardResources resources, byte[] mtb) {
		this(mtb, resources.getMaximumResponseLength());
	}

	/**
	 * @param mtb                   the CBOR encoded MTB to return
	 * @param maximumResponseLength the maximum number of bytes of the MTB in each response
	 */

	public ValidGetMobileTicketBundle(byte[] mtb, int maximumResponseLength) {
		this.mtb = mtb;
		this.maximumResponseLength = maximumResponseLength;
	}

	@Override
	public byte[] command(byte[] command) {
		current = mtb;
		offset = 0;
		return next(command);
	}

	@Override
	public byte[] getResponse(byte[] command) {
		return next(command);
	}

	private byte[] next(byte[] command) {
		int length = Math.min(Math.min(maximumResponseLength, new CommandAPDU(command).getNe()), current.length - offset);
		int remaining = current.length - offset - length;

		byte[] part = new byte[length];
		System.arraycopy(current, offset, part, 0, length);
		offset += length;

		return StatusWords.append(part, remaining > 0 ? StatusWords.more(remaining) : StatusWords.SUCCESS);
	}
}
