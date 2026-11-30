/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import java.io.File;

import db.DBHandle;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.framework.data.OpenMode;
import ghidra.GhidraApplicationLayout;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.Register;
import ghidra.util.task.TaskMonitor;

/**
 * Dumps the register table of a program's language in the text format the Rust
 * {@code ghidra-lang} crate reads: one {@code name offset size} triple per line, offset
 * and size in hex without prefix, size being the register's minimum byte size (the size
 * {@code ParamEntry} resolution uses). Registers are sorted by offset then size then name
 * so the output is stable.
 *
 * Usage: OracleRegisters <program-file> — the program only supplies its language.
 */
public class OracleRegisters {
	public static void main(String[] args) throws Exception {
		if (args.length != 1) {
			System.err.println("usage: OracleRegisters <program-file>");
			System.exit(2);
		}
		Application.initializeApplication(new GhidraApplicationLayout(),
			new HeadlessGhidraApplicationConfiguration());
		DBHandle h = new DBHandle(new File(args[0]));
		try {
			ProgramDB p = new ProgramDB(h, OpenMode.IMMUTABLE, TaskMonitor.DUMMY,
				OracleRegisters.class);
			try {
				java.util.List<Register> regs =
					new java.util.ArrayList<>(p.getLanguage().getRegisters());
				regs.sort((a, b) -> {
					int c = Long.compare(a.getOffset(), b.getOffset());
					if (c != 0) {
						return c;
					}
					c = Integer.compare(a.getMinimumByteSize(), b.getMinimumByteSize());
					if (c != 0) {
						return c;
					}
					return a.getName().compareTo(b.getName());
				});
				for (Register reg : regs) {
					System.out.println(reg.getName() + " " +
						Long.toHexString(reg.getOffset()) + " " +
						Integer.toHexString(reg.getMinimumByteSize()));
				}
			}
			finally {
				p.release(OracleRegisters.class);
			}
		}
		finally {
			h.close();
		}
	}
}
