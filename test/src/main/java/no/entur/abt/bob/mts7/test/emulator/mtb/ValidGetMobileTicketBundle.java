package no.entur.abt.bob.mts7.test.emulator.mtb;

import java.util.function.Supplier;

import no.entur.abt.bob.mts7.test.SimulatedCard;
import no.entur.abt.bob.mts7.test.emulator.EmulatedCard;
import no.entur.abt.bob.mts7.test.emulator.GetMobileTicketBundle;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Valid: the card returns its MTB, in responses of at most its maximum response length (or Ne, if less), and the rest using response chaining (61xx and GET
 * RESPONSE).
 */

public class ValidGetMobileTicketBundle implements GetMobileTicketBundle {

	private final Supplier<byte[]> mtb;
	private final int maximumResponseLength;

	private byte[] current;
	private int offset;

	public ValidGetMobileTicketBundle(EmulatedCard card) {
		this(card::getMobileTicketBundle, card.getMaximumResponseLength());
	}

	/**
	 * @param mtb                   the CBOR encoded MTB, asked for at the start of each read
	 * @param maximumResponseLength the maximum number of bytes of the MTB in each response
	 */

	public ValidGetMobileTicketBundle(Supplier<byte[]> mtb, int maximumResponseLength) {
		this.mtb = mtb;
		this.maximumResponseLength = maximumResponseLength;
	}

	@Override
	public byte[] command(byte[] command) {
		current = mtb.get();
		offset = 0;
		return next(command);
	}

	@Override
	public byte[] getResponse(byte[] command) {
		return next(command);
	}

	private byte[] next(byte[] command) {
		int length = Math.min(Math.min(maximumResponseLength, SimulatedCard.getNe(command)), current.length - offset);
		int remaining = current.length - offset - length;

		byte[] part = new byte[length];
		System.arraycopy(current, offset, part, 0, length);
		offset += length;

		return StatusWords.append(part, remaining > 0 ? StatusWords.more(remaining) : StatusWords.SUCCESS);
	}
}
