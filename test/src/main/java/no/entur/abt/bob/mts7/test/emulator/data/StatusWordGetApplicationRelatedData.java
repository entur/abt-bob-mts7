package no.entur.abt.bob.mts7.test.emulator.data;

import no.entur.abt.bob.mts7.test.emulator.GetApplicationRelatedData;
import no.entur.abt.bob.mts7.test.emulator.ScriptedCommandHandler;

/**
 * Sabotage: the card answers the command with a status word, and nothing else, every time: for example 6A88 (referenced data not found) or 6985
 * (conditions of use not satisfied).
 */

public class StatusWordGetApplicationRelatedData extends ScriptedCommandHandler implements GetApplicationRelatedData {

	/**
	 * @param statusWord the status word, for example 0x6A88
	 */

	public StatusWordGetApplicationRelatedData(int statusWord) {
		super(new byte[] { (byte) (statusWord >>> 8), (byte) statusWord });
	}
}
