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
	private final boolean leIgnored;
	private final boolean remainingLength;
	private final boolean leAssumed;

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
		this(mtb, resources.getMaximumResponseLength(), resources.isLeIgnored(), resources.isRemainingLength(), resources.isLeAssumed());
	}

	/**
	 * @param mtb                   the CBOR encoded MTB to return
	 * @param maximumResponseLength the maximum number of bytes of the MTB in each response
	 */

	public ValidGetMobileTicketBundle(byte[] mtb, int maximumResponseLength) {
		this(mtb, maximumResponseLength, false);
	}

	/**
	 * @param mtb                   the CBOR encoded MTB to return
	 * @param maximumResponseLength the maximum number of bytes of the MTB in each response
	 * @param leIgnored             whether the card returns as much as it does to an Le of 00, whatever Le a command has (see
	 *                              {@linkplain EmulatedMts7CardResources.Builder#withLeIgnored(boolean)})
	 */

	public ValidGetMobileTicketBundle(byte[] mtb, int maximumResponseLength, boolean leIgnored) {
		this(mtb, maximumResponseLength, leIgnored, true);
	}

	/**
	 * @param mtb                   the CBOR encoded MTB to return
	 * @param maximumResponseLength the maximum number of bytes of the MTB in each response
	 * @param leIgnored             whether the card returns as much as it does to an Le of 00, whatever Le a command has (see
	 *                              {@linkplain EmulatedMts7CardResources.Builder#withLeIgnored(boolean)})
	 * @param remainingLength       whether the card says how many bytes are left when there is more (61xx), or answers 61 00 (see
	 *                              {@linkplain EmulatedMts7CardResources.Builder#withRemainingLength(boolean)})
	 */

	public ValidGetMobileTicketBundle(byte[] mtb, int maximumResponseLength, boolean leIgnored, boolean remainingLength) {
		this(mtb, maximumResponseLength, leIgnored, remainingLength, false);
	}

	/**
	 * @param mtb                   the CBOR encoded MTB to return
	 * @param maximumResponseLength the maximum number of bytes of the MTB in each response
	 * @param leIgnored             whether the card returns as much as it does to an Le of 00, whatever Le a command has (see
	 *                              {@linkplain EmulatedMts7CardResources.Builder#withLeIgnored(boolean)})
	 * @param remainingLength       whether the card says how many bytes are left when there is more (61xx), or answers 61 00 (see
	 *                              {@linkplain EmulatedMts7CardResources.Builder#withRemainingLength(boolean)})
	 * @param leAssumed             whether the card returns as much as it does to an Le of 00 to a command without Le (see
	 *                              {@linkplain EmulatedMts7CardResources.Builder#withLeAssumed(boolean)})
	 */

	public ValidGetMobileTicketBundle(byte[] mtb, int maximumResponseLength, boolean leIgnored, boolean remainingLength, boolean leAssumed) {
		this.mtb = mtb;
		this.maximumResponseLength = maximumResponseLength;
		this.leIgnored = leIgnored;
		this.remainingLength = remainingLength;
		this.leAssumed = leAssumed;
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
		CommandAPDU apdu = new CommandAPDU(command);
		int ne = apdu.getNe();
		if (leIgnored || (leAssumed && ne == 0)) {
			// as much as the form of the command has room for, as for an Le of 00: whatever Le is, or if the command has none
			ne = apdu.isExtendedLength() ? 65536 : 256;
		}
		int length = Math.min(Math.min(maximumResponseLength, ne), current.length - offset);
		int remaining = current.length - offset - length;

		byte[] part = new byte[length];
		System.arraycopy(current, offset, part, 0, length);
		offset += length;

		if (remaining == 0) {
			return StatusWords.append(part, StatusWords.SUCCESS);
		}
		return StatusWords.append(part, StatusWords.more(remainingLength ? remaining : 0));
	}
}
