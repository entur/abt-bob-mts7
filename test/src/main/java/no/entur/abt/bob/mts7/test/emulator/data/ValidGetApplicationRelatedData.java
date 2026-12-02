package no.entur.abt.bob.mts7.test.emulator.data;

import no.entur.abt.bob.mts7.test.emulator.CardResources;
import no.entur.abt.bob.mts7.test.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Valid: the card returns its application-related data (6E).
 */

public class ValidGetApplicationRelatedData implements GetApplicationRelatedData {

	private final CardResources resources;

	public ValidGetApplicationRelatedData(CardResources resources) {
		this.resources = resources;
	}

	@Override
	public byte[] command(byte[] command) {
		return StatusWords.success(resources.getApplicationRelatedData());
	}
}
