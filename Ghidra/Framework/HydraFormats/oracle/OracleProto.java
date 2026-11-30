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
import java.util.ArrayList;

import db.DBHandle;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.framework.data.OpenMode;
import ghidra.GhidraApplicationLayout;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;

/**
 * Oracle for the {@code ghidra-lang} crate: for the program's default prototype model,
 * dumps the fully-resolved parameter-entry model and the outcome of assigning storage to a
 * fixed matrix of parameter-type lists. The Rust side parses the same `.cspec` and
 * reproduces both dumps byte for byte.
 *
 * Usage: OracleProto <program-file>
 */
public class OracleProto {
	private static String vn(Varnode v) {
		return v.getAddress().getAddressSpace().getName() + ":" +
			Long.toHexString(v.getOffset()) + ":" + v.getSize();
	}

	private static void dumpEntries(ParamList list, String tag) {
		if (!(list instanceof ParamListStandard std)) {
			System.out.println(tag + " class=" + list.getClass().getName());
			return;
		}
		int numgroup = 0;
		for (int i = 0; i < std.getNumParamEntry(); i++) {
			ParamEntry e = std.getEntry(i);
			for (int g : e.getAllGroups()) {
				numgroup = Math.max(numgroup, g + 1);
			}
		}
		System.out.println(tag + " numgroup=" + numgroup);
		for (int i = 0; i < std.getNumParamEntry(); i++) {
			ParamEntry e = std.getEntry(i);
			StringBuilder sb = new StringBuilder();
			sb.append(tag).append(" entry[").append(i).append("]");
			sb.append(" groups=");
			String sep = "";
			for (int g : e.getAllGroups()) {
				sb.append(sep).append(g);
				sep = ",";
			}
			sb.append(" type=").append(e.getType());
			sb.append(" minsize=").append(e.getMinSize());
			sb.append(" size=").append(e.getSize());
			sb.append(" align=").append(e.getAlign());
			sb.append(" exclusion=").append(e.isExclusion());
			sb.append(" space=").append(e.getSpace().getName());
			sb.append(" base=").append(Long.toHexString(e.getAddressBase()));
			System.out.println(sb.toString());
		}
	}

	private static String storage(java.util.List<Varnode> varnodes, ProgramDB p) {
		if (varnodes == null) {
			return "UNASSIGNED";
		}
		StringBuilder sb = new StringBuilder();
		String sep = "";
		for (Varnode v : varnodes) {
			sb.append(sep);
			Register reg = p.getLanguage().getRegister(v.getAddress(), v.getSize());
			if (reg != null && v.getAddress().getAddressSpace().isRegisterSpace()) {
				sb.append(reg.getName());
			}
			else {
				sb.append(v.getAddress().getAddressSpace().getName()).append(":0x")
					.append(Long.toHexString(v.getOffset())).append(":").append(v.getSize());
			}
			sep = ",";
		}
		return sb.toString();
	}

	public static void main(String[] args) throws Exception {
		if (args.length != 1) {
			System.err.println("usage: OracleProto <program-file>");
			System.exit(2);
		}
		Application.initializeApplication(new GhidraApplicationLayout(),
			new HeadlessGhidraApplicationConfiguration());
		DBHandle h = new DBHandle(new File(args[0]));
		try {
			ProgramDB p = new ProgramDB(h, OpenMode.IMMUTABLE, TaskMonitor.DUMMY,
				OracleProto.class);
			try {
				DataTypeManager dtm = p.getDataTypeManager();
				CompilerSpec cspec = p.getCompilerSpec();
				PrototypeModel proto = cspec.getDefaultCallingConvention();
				System.out.println("prototype=" + proto.getName());
				System.out.println("extrapop=" + proto.getExtrapop());
				System.out.println("stackshift=" + proto.getStackshift());
				dumpEntries(proto.getInputResource(), "input");
				dumpEntries(proto.getOutputResource(), "output");
				System.out.println("unaffected:");
				for (Varnode v : proto.getUnaffectedList()) {
					System.out.println("  " + vn(v));
				}
				System.out.println("killedbycall:");
				for (Varnode v : proto.getKilledByCallList()) {
					System.out.println("  " + vn(v));
				}

				// Assignment matrix.
				DataType intT = IntegerDataType.dataType;
				DataType floatT = FloatDataType.dataType;
				DataType doubleT = DoubleDataType.dataType;
				DataType charT = CharDataType.dataType;
				DataType longlongT = LongLongDataType.dataType;
				DataType ptrT = new Pointer32DataType();

				ArrayList<int[]> structSizes = new ArrayList<>();
				for (int s = 1; s <= 20; s++) {
					structSizes.add(new int[] { s });
				}

				System.out.println("matrix:");
				// Single primitives.
				DataType[] singles = { charT, intT, longlongT, floatT, doubleT, ptrT };
				String[] singleNames = { "char", "int", "longlong", "float", "double", "ptr" };
				for (int i = 0; i < singles.length; i++) {
					assignCase(p, proto, singleNames[i], new DataType[] { singles[i] });
				}
				// 1..8 ints in a row.
				for (int n = 1; n <= 8; n++) {
					DataType[] dts = new DataType[n];
					java.util.Arrays.fill(dts, intT);
					assignCase(p, proto, "int-x" + n, dts);
				}
				// Alternating float/int up to 8.
				for (int n = 2; n <= 8; n += 2) {
					DataType[] dts = new DataType[n];
					for (int i = 0; i < n; i++) {
						dts[i] = (i % 2 == 0) ? floatT : intT;
					}
					assignCase(p, proto, "floatint-x" + n, dts);
				}
				// Doubles in a row (1..6).
				for (int n = 1; n <= 6; n++) {
					DataType[] dts = new DataType[n];
					java.util.Arrays.fill(dts, doubleT);
					assignCase(p, proto, "double-x" + n, dts);
				}
				// Structs of size 1..20.
				for (int[] sz : structSizes) {
					Structure struct = new StructureDataType("s" + sz[0], sz[0], dtm);
					assignCase(p, proto, "struct" + sz[0], new DataType[] { struct });
				}
				// Hidden-return interaction: a struct return type consuming an input slot
				// shifts the input parameters. These cases pin the hidden-pointer allocation.
				for (int sz : new int[] { 3, 9, 12 }) {
					Structure struct = new StructureDataType("hr" + sz, sz, dtm);
					assignCase(p, proto, "structret" + sz + "-int", new DataType[] { struct, intT });
					assignCase(p, proto, "structret" + sz + "-int-int",
						new DataType[] { struct, intT, intT });
					assignCase(p, proto, "structret" + sz + "-float",
						new DataType[] { struct, floatT });
				}
				// The auto-parameter path: hidden return pointers are inserted as input
				// parameters and consume input slots.
				for (int sz : new int[] { 3, 9 }) {
					Structure struct = new StructureDataType("ahr" + sz, sz, dtm);
					assignCaseAuto(p, proto, "auto-structret" + sz + "-int",
						new DataType[] { struct, intT }, true);
					assignCaseAuto(p, proto, "auto-structret" + sz + "-int-int",
						new DataType[] { struct, intT, intT }, true);
				}
				assignCaseAuto(p, proto, "auto-int-x2", new DataType[] { intT, intT }, true);
				assignCaseAuto(p, proto, "auto-struct4-int",
					new DataType[] { new StructureDataType("as4", 4, dtm), intT }, true);
				// Mixed pairs/triples probing group interaction.
				assignCase(p, proto, "int-float-int", new DataType[] { intT, floatT, intT });
				// Structs in input positions: conversion rules and value passing. Element 0
				// is the return type (int), the struct is an input parameter.
				for (int sz = 1; sz <= 12; sz++) {
					Structure struct = new StructureDataType("is" + sz, sz, dtm);
					assignCase(p, proto, "int-struct" + sz, new DataType[] { intT, struct });
				}
				for (int sz = 1; sz <= 12; sz++) {
					Structure struct = new StructureDataType("ims" + sz, sz, dtm);
					assignCase(p, proto, "int-struct" + sz + "-int",
						new DataType[] { intT, struct, intT });
				}
				assignCase(p, proto, "float-float-int",
					new DataType[] { floatT, floatT, intT });
				assignCase(p, proto, "ptr-ptr-ptr-ptr-ptr",
					new DataType[] { ptrT, ptrT, ptrT, ptrT, ptrT });
				// __thiscall: the `this` auto parameter. Key cases only.
				PrototypeModel thiscall = cspec.getCallingConvention("__thiscall");
				System.out.println("thiscall:");
				if (thiscall != null) {
					assignCaseAuto(p, thiscall, "tc-auto-int-x2", new DataType[] { intT, intT }, true);
					assignCaseAuto(p, thiscall, "tc-auto-structret9-int",
						new DataType[] { new StructureDataType("tcsr9", 9, dtm), intT }, true);
					assignCaseAuto(p, thiscall, "tc-int-x2", new DataType[] { intT, intT }, false);
					assignCase(p, thiscall, "tc-floatint-x4",
						new DataType[] { floatT, intT, floatT, intT });
				}
				else {
					System.out.println("no thiscall model");
				}
				// Return-value assignment: single types as output.
				System.out.println("return:");
				for (int i = 0; i < singles.length; i++) {
					returnCase(p, proto, singleNames[i], singles[i]);
				}
				for (int[] sz : structSizes) {
					Structure struct = new StructureDataType("rs" + sz[0], sz[0], dtm);
					returnCase(p, proto, "struct" + sz[0], struct);
				}
			}
			finally {
				p.release(OracleProto.class);
			}
		}
		finally {
			h.close();
		}
	}

	private static void assignCase(ProgramDB p, PrototypeModel proto, String tag, DataType[] dts) {
		assignCaseAuto(p, proto, tag, dts, false);
	}

	private static void assignCaseAuto(ProgramDB p, PrototypeModel proto, String tag, DataType[] dts,
			boolean auto) {
		StringBuilder sb = new StringBuilder(tag + ":");
		try {
			VariableStorage[] res = proto.getStorageLocations(p, dts, auto, false);
			for (VariableStorage vs : res) {
				sb.append(" ").append(describeStorage(vs, p));
			}
		}
		catch (Exception e) {
			sb.append(" ERROR ").append(e.getClass().getSimpleName());
		}
		System.out.println(sb.toString());
	}

	private static void returnCase(ProgramDB p, PrototypeModel proto, String tag, DataType dt) {
		try {
			VariableStorage vs = proto.getReturnLocation(dt, p);
			System.out.println(tag + ": " + describeStorage(vs, p));
		}
		catch (Exception e) {
			System.out.println(tag + ": ERROR " + e.getClass().getSimpleName());
		}
	}

	private static String describeStorage(VariableStorage vs, ProgramDB p) {
		if (vs == null) {
			return "UNASSIGNED";
		}
		try {
			Varnode[] nodes = vs.getVarnodes();
			if (nodes == null || nodes.length == 0 || nodes[0] == null) {
				return "UNASSIGNED";
			}
			return storage(java.util.Arrays.asList(nodes), p);
		}
		catch (Exception e) {
			return "BADSTORAGE";
		}
	}
}
