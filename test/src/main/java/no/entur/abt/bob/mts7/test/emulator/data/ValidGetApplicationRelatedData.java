package no.entur.abt.bob.mts7.test.emulator.data;

import no.entur.abt.bob.mts7.test.emulator.EmulatedCard;
import no.entur.abt.bob.mts7.test.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Valid: the card returns its application-related data (6E).
 */

public class ValidGetApplicationRelatedData implements GetApplicationRelatedData {

	private final EmulatedCard card;

	public ValidGetApplicationRelatedData(EmulatedCard card) {
		this.card = card;
	}

	@Override
	public byte[] command(byte[] command) {
		return StatusWords.success(card.getApplicationRelatedData());
	}
}
