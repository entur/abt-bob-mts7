package no.entur.abt.bob.mts7.emulator.data;

import no.entur.abt.bob.mts7.emulator.Mts7CardResources;
import no.entur.abt.bob.mts7.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.emulator.StatusWords;

/**
 * Valid: the card returns its application-related data (6E).
 */

public class ValidGetApplicationRelatedData implements GetApplicationRelatedData {

	private final Mts7CardResources resources;

	public ValidGetApplicationRelatedData(Mts7CardResources resources) {
		this.resources = resources;
	}

	@Override
	public byte[] command(byte[] command) {
		return StatusWords.success(resources.getApplicationRelatedData());
	}
}
