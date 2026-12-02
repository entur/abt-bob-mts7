package no.entur.abt.bob.mts7.test.emulator.select;

import no.entur.abt.bob.mts7.test.emulator.CardResources;
import no.entur.abt.bob.mts7.test.emulator.SelectApplication;
import no.entur.abt.bob.mts7.test.emulator.StatusWords;

/**
 * Valid: the card returns the File Management Data (64) with its application-related data (6E).
 */

public class FileManagementDataSelectApplication implements SelectApplication {

	private final CardResources resources;

	public FileManagementDataSelectApplication(CardResources resources) {
		this.resources = resources;
	}

	@Override
	public byte[] command(byte[] command) {
		return StatusWords.success(CardResources.tlv(0x64, resources.getApplicationRelatedData()));
	}
}
