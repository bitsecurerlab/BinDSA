import java.io.BufferedWriter;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import org.json.simple.JSONArray;
import org.json.simple.JSONObject;

import ghidra.app.cmd.data.CreateArrayCmd;
import ghidra.app.cmd.function.ApplyFunctionDataTypesCmd;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangNode;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTokenGroup;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.BuiltInDataTypeManager;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DefaultDataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeBlockBasic;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

public class IndirectCallTargetResolving extends GhidraScript {
	private static final Comparator<Function> FUNC_BY_ENTRY = (a, b) -> a.getEntryPoint().compareTo(b.getEntryPoint());
	private static final Comparator<Address> ADDR_ASC = Address::compareTo;

	private static <T> Iterable<T> sortedByKey(HashMap<Address, T> map) {
		TreeMap<Address, T> sorted = new TreeMap<>(ADDR_ASC);
		sorted.putAll(map);
		return sorted.values();
	}

	private int nextId = 0;
	public static DecompInterface decomplib;
	Address textBegin;
	Address textEnd;
	private LinkedHashMap<Function, Graph> allLocalGraphs = new LinkedHashMap<Function, Graph>();
	private LinkedHashMap<Function, Graph> allBUGraphs = new LinkedHashMap<Function, Graph>();
	private GlobalRegion globalRegion;
	private ArrayList<TreeSet<Function>> sccs = new ArrayList<TreeSet<Function>>();
	private LinkedHashMap<Address, HashSet<Cell>> allMemAccessInstrMap = new LinkedHashMap<Address, HashSet<Cell>>();
	public static long TOP = Long.MAX_VALUE;
	public static int TOP_FIELD = Integer.MAX_VALUE;

	public HashSet<Address> indirectCallSiteAddrs = new HashSet<Address>();
	public static String targetPath = System.getProperty("user.home") + "/spec2006x86/O2_g3_out/targets.txt";
	public static String outPath = System.getProperty("user.home") + "/spec2006x86/O2_g3_out/solved_copy.jsonl";
	public static String hPath = System.getProperty("user.home") + "/spec2006x86/O2_g3_out/H.csv";
	public static String decompiledPath = System.getProperty("user.home") + "/spec2006x86/decompiled/";
	public static String memAccessPath = System.getProperty("user.home") + "/spec2006x86/O2_g3_out/mem_access.txt";
	public static HashSet<Function> targetFuncSuperSet = new HashSet<Function>();

	public static Address toDefaultAddress(Program program, long offset) {
		try {
			return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
		} catch (Exception e) {
			return null;
		}
	}

	public static Address asMemoryAddress(Program program, Address address) {
		if (address == null)
			return null;
		Address memAddr = address;
		if (!memAddr.isMemoryAddress() && !memAddr.isExternalAddress())
			memAddr = toDefaultAddress(program, memAddr.getOffset());
		if (memAddr == null || memAddr.isExternalAddress())
			return memAddr;

		// AArch32 function pointers use bit 0 to mark Thumb state. Ghidra stores
		// the function entry at the corresponding even address, so normalize the
		// tagged pointer only when that even address is a known function entry.
		if ("ARM".equalsIgnoreCase(program.getLanguage().getProcessor().toString())
				&& (memAddr.getOffset() & 1L) != 0) {
			Address thumbEntry = memAddr.getAddressSpace().getAddress(memAddr.getOffset() & ~1L);
			if (program.getFunctionManager().getFunctionAt(thumbEntry) != null)
				return thumbEntry;
		}
		return memAddr;
	}

	public JSONArray nodes = new JSONArray();
	public JSONArray edges = new JSONArray();
	HashMap<String, JSONObject> funcMap = new HashMap<String, JSONObject>();
	HashMap<DSNode, JSONObject> dsnodeMap = new HashMap<DSNode, JSONObject>();
	private boolean singleEntry = false;
	private boolean propagateTaint = false;
	// Disable node collapse for reproducing cases where argument-field collapse
	// loses indirect-call targets. This costs additional memory on larger inputs.
	public static boolean conductCollapse = !"1".equals(System.getenv("BINDSA_DISABLE_COLLAPSE"));
	// Keep top-down enabled by default; this switch is for controlled ablations.
	public static boolean conductTopDown = !"1".equals(System.getenv("BINDSA_DISABLE_TOPDOWN"));
	public int count_ghidra = 0;
	public int count_ghidra0 = 0;
	public int count_ghidra2 = 0;

	public JSONObject getFuncJSON(Function f) {
		/*
		 * { "key": "__cxa_finalize_thunk", "attributes": { "label":
		 * "__cxa_finalize_thunk", "modularity_class": 1, "MemoryObject": "null",
		 * "Offset": "null" } }
		 */
		JSONObject funcObj = new JSONObject();
		funcObj.put("key", f.toString());
		JSONObject attr = new JSONObject();
		attr.put("label", f.toString());
		attr.put("modularity_class", "1");
		attr.put("MemoryObject", "null");
		attr.put("Offset", "null");
		funcObj.put("attributes", attr);
		return funcObj;
	}

	public String addDSNodeJSON(DSNode ds, String label) {
		if (dsnodeMap.containsKey(ds))
			return (String) dsnodeMap.get(ds).get("key");
		JSONObject funcObj = new JSONObject();
		funcObj.put("key", label + "@offset0");
		JSONObject attr = new JSONObject();
		attr.put("label", label + "@offset0");
		attr.put("modularity_class", "1");
		attr.put("MemoryObject", label);
		attr.put("Offset", "0");
		funcObj.put("attributes", attr);
		dsnodeMap.put(ds, funcObj);
		nodes.add(funcObj);
		return (String) funcObj.get("key");
	}

	public void callGraphToJSON() {
		JSONObject callgraph = new JSONObject();
		FunctionIterator functionManager = this.currentProgram.getFunctionManager().getFunctions(true);

		for (Function func : functionManager) {
			if (funcMap.get(func.toString()) == null) {
				funcMap.put(func.toString(), getFuncJSON(func));
				nodes.add(funcMap.get(func.toString()));
			}
			for (Function callee : func.getCalledFunctions(monitor)) {
				if (funcMap.get(callee.toString()) == null) {
					funcMap.put(callee.toString(), getFuncJSON(callee));
					nodes.add(funcMap.get(callee.toString()));
				}

				/*
				 * { "key": "0", "source": "_init", "target": "__gmon_start___thunk",
				 * "attributes": { "weight": 1.0 } }
				 */
				JSONObject edgeObj = new JSONObject();
				edgeObj.put("key", String.valueOf(edges.size()));
				edgeObj.put("source", func.toString());
				edgeObj.put("target", callee.toString());
				edges.add(edgeObj);
			}
		}
		functionManager = this.currentProgram.getFunctionManager().getFunctions(true);

		for (Function func : functionManager) {
			Graph g = allBUGraphs.get(func);
			if (g == null)
				continue;
			for (long offset : g.getStackObjPtr().keySet()) {
				DSNode obj = g.getStackObjPtr().get(offset);
				HashSet<Function> r = obj.getAllReadFunc();
				HashSet<Function> w = obj.getAllWriteFunc();
				if (r.size() > 1 || w.size() > 1) {
					String key = addDSNodeJSON(obj,
							"MemoryObject_" + func.getName() + "_Stackoffset" + String.valueOf(offset));
					for (Function f : r) {
						JSONObject edgeObj = new JSONObject();
						edgeObj.put("key", String.valueOf(edges.size()));
						edgeObj.put("source", key);
						edgeObj.put("target", f.toString());
						edges.add(edgeObj);
					}

					for (Function f : w) {
						JSONObject edgeObj = new JSONObject();
						edgeObj.put("key", String.valueOf(edges.size()));
						edgeObj.put("source", f.toString());
						edgeObj.put("target", key);
						edges.add(edgeObj);
					}
				}
			}
		}

		for (Address addr : new TreeMap<>(globalRegion.getGlobalPtr()).keySet()) {
			Cell c = globalRegion.getGlobalPtr().get(addr);
			DSNode obj = c.getParent();
			if (dsnodeMap.containsKey(obj))
				continue;
			HashSet<Function> r = obj.getAllReadFunc();
			HashSet<Function> w = obj.getAllWriteFunc();
			if (r.size() > 1 || w.size() > 1) {
				String key = addDSNodeJSON(obj, "MemoryObject_Global_" + addr.toString());
				for (Function f : r) {
					JSONObject edgeObj = new JSONObject();
					edgeObj.put("key", String.valueOf(edges.size()));
					edgeObj.put("source", key);
					edgeObj.put("target", f.toString());
					edges.add(edgeObj);
				}
				for (Function f : w) {
					JSONObject edgeObj = new JSONObject();
					edgeObj.put("key", String.valueOf(edges.size()));
					edgeObj.put("source", f.toString());
					edgeObj.put("target", key);
					edges.add(edgeObj);
				}
			}
		}
		callgraph.put("nodes", nodes);
		callgraph.put("links", edges);

		try {
			Files.write(Paths.get(IndirectCallTargetResolving.decompiledPath + currentProgram.getName() + ".json"),
					callgraph.toJSONString().getBytes());
		} catch (IOException e) {
			System.out.println("An error occurred.");
			e.printStackTrace();
		}
	}

	/*
	 * set up the decompiler
	 */
	private DecompInterface setUpDecompiler(Program program) {
		DecompInterface decompInterface = new DecompInterface();
		DecompileOptions options;
		options = new DecompileOptions();
//		PluginTool tool = state.getTool();
//		if (tool != null) {
//			OptionsService service = tool.getService(OptionsService.class);
//			if (service != null) {
//				ToolOptions opt = service.getOptions("Decompiler");
//				options.grabFromToolAndProgram(null, opt, program);
//			}
//		}
		decompInterface.setOptions(options);
		decompInterface.toggleCCode(true);
		decompInterface.toggleSyntaxTree(true);
		decompInterface.setSimplificationStyle("decompile");

		return decompInterface;
	}

	private DecompileResults decompileFunction(Function f) {
		DecompileResults dRes = null;

		try {
			dRes = decomplib.decompileFunction(f, decomplib.getOptions().getDefaultTimeout(), getMonitor());
//			DecompilerSwitchAnalysisCmd cmd = new DecompilerSwitchAnalysisCmd(dRes);
//			cmd.applyTo(currentProgram);
		} catch (Exception exc) {
			DebugUtil.print("EXCEPTION IN DECOMPILATION!\n");
			exc.printStackTrace();
		}

		return dRes;
	}

	public HashMap<PcodeOp, ArrayList<ClangToken>> mapPcodeOpToClangTokenList(ClangTokenGroup ccode) {
		List<ClangNode> lst = new ArrayList<ClangNode>();
		ccode.flatten(lst);
		List<ClangLine> lines = DecompilerUtils.toLines(ccode);
		HashMap<PcodeOp, ArrayList<ClangToken>> mapping = new HashMap<PcodeOp, ArrayList<ClangToken>>();

		for (ClangLine l : lines) {
//			println(l.toString());
			for (ClangToken c : l.getAllTokens()) {
				if (c.getPcodeOp() != null) {
//					println("--- " + c.toString() + " " + c.getPcodeOp().toString() + " " + c.getPcodeOp().getSeqnum().toString());
					if (!mapping.containsKey(c.getPcodeOp())) {
						mapping.put(c.getPcodeOp(), new ArrayList<ClangToken>());
					}
					mapping.get(c.getPcodeOp()).add(c);
				}
			}
		}
		return mapping;
	}

	public void export(ClangTokenGroup ccode, Function f) {
		try {
			String name;
			if (f.isThunk())
				name = f.getName() + "_thunk";
			else
				name = f.getName();

			BufferedWriter out = new BufferedWriter(new OutputStreamWriter(
					new FileOutputStream(IndirectCallTargetResolving.decompiledPath + name + ".c")));
			List<ClangLine> lines = DecompilerUtils.toLines(ccode);
			for (ClangLine l : lines) {
				out.write(l.toString());
				out.newLine();
			}
			out.close();
		} catch (Exception e) {
			// TODO Auto-generated catch block
			e.printStackTrace();
		}

	}

	public void analyzeLocalFuncs(Function f) {
		try {
			if (f.toString().equals("default_bzalloc")) {
				DataType dt = currentProgram.getDataTypeManager().getDataType("bzip2/void *");
				f.setReturnType(dt, SourceType.ANALYSIS);
			}
		} catch (InvalidInputException e) {
			// TODO Auto-generated catch block
			e.printStackTrace();
		}

		DecompileResults dRes = decompileFunction(f);
		HighFunction hfunction = dRes.getHighFunction();
		if (hfunction == null)
			return;

		Graph localGraph = new Graph();
		allLocalGraphs.put(f, localGraph);
		localGraph.setF(f);
		localGraph.setAllGlobals(globalRegion);
		localGraph.setAllLocalGraphs(allLocalGraphs);
		localGraph.setMemAccessInstrMap(allMemAccessInstrMap);

		ClangTokenGroup ccode = dRes.getCCodeMarkup();
		HashMap<PcodeOp, ArrayList<ClangToken>> mapping = mapPcodeOpToClangTokenList(ccode);
		localGraph.setMapping(mapping);
		export(ccode, f);

		ArrayList<PcodeBlockBasic> bb = hfunction.getBasicBlocks();
		bb.sort(Comparator.comparing(PcodeBlockBasic::getStart));

		if (bb.size() == 0)
			return;

		Boolean[] visited = new Boolean[bb.size()];
		Arrays.fill(visited, Boolean.FALSE);

		Queue<PcodeBlockBasic> workList = new LinkedList<>();
		workList.addAll(bb);
		for (int i = 0; i < hfunction.getFunctionPrototype().getNumParams(); i++) {
			HighVariable highVariable = hfunction.getFunctionPrototype().getParam(i).getHighVariable();
			Varnode key = highVariable == null ? null : highVariable.getRepresentative();
			localGraph.addArg(key, "ARG" + String.valueOf(i + 1));
		}

		int it = 0;
		Varnode targetNode = null;
		while (!workList.isEmpty() && !monitor.isCancelled()) {
			boolean stateChanged = false;
			PcodeBlockBasic pBB = workList.remove();
			Iterator<PcodeOp> opIter = pBB.getIterator();
			it++;
			if (it / bb.size() > 4) {
				DebugUtil.print("dead loop!!!");
				break;
			}

			while (opIter.hasNext()) {
				PcodeOp pcodeOp = opIter.next();
				boolean changed = analyzePcodeOp(pcodeOp, localGraph);
				stateChanged = stateChanged || changed;
			}

			if (stateChanged) {
				int neighbours = pBB.getOutSize();
				for (int i = 0; i < neighbours; i++) {
					if (!workList.contains(pBB.getOut(i)))
						workList.add((PcodeBlockBasic) pBB.getOut(i));
				}
			}
		}
		localGraph.setMapping(null);

		DebugUtil.print("Used memory "
				+ String.valueOf(Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory()));
		DebugUtil.print("Free memory" + String.valueOf(Runtime.getRuntime().freeMemory()));
		DebugUtil.print("node size: " + localGraph.getEv().size());

	}

	public long parseScalar(String symbol) {
		long ret;
		if ("VZERO".equals(symbol)) {
			ret = 0;
		} else if (symbol.startsWith("0x")) {
			ret = new BigInteger(symbol.substring(2), 16).longValue();
		} else {
			ret = new BigInteger(symbol, 10).longValue();
		}

		return ret;
	}

	public Address getPossiblePointer(PcodeOp pcodeOp) {
		PcodeOp def = pcodeOp.getInput(2).getDef();
		if (def != null && def.getOpcode() == PcodeOp.PTRSUB) {
			Address offset = def.getInput(1).getAddress();

			if (offset.isMemoryAddress())
				return offset;
			Address memAddr = asMemoryAddress(currentProgram, offset);
			if (memAddr == null)
				return null;
			Instruction instr = currentProgram.getListing().getInstructionAt(memAddr);
			if (instr != null)
				return memAddr;
		}
		return null;
	}

	public static HashSet<Address> getPossibleFuncPointer(HashSet<Address> allpointers, Program curProgram) {
		HashSet<Address> fps = new HashSet<Address>();
		for (Address p : allpointers) {
			Address memAddr = isFuncPointer(p, curProgram);
			if (memAddr != null)
				fps.add(memAddr);
		}
		return fps;
	}

	public static int mod(int a, int b) {
		if (b == 0)
			return a;
		return (a % b + b) % b;
	}

	public static long mod(long a, long b) {
		return b == 0 ? a : Math.floorMod(a, Math.abs(b));
	}

	public static Address isFuncPointer(Address p, Program curProgram) {
		Address memAddr = asMemoryAddress(curProgram, p);
		if (memAddr == null)
			return null;
		Function fp = curProgram.getFunctionManager().getFunctionAt(memAddr);
		if (fp != null) {
			IndirectCallTargetResolving.targetFuncSuperSet.add(fp);
			return memAddr;
		}
		return null;
	}

	public boolean isSmallConstants(long offset) {
		if (0 < offset && offset < currentProgram.getDefaultPointerSize())
			return true;
		if (0 > offset && offset > -currentProgram.getDefaultPointerSize())
			return true;
		return false;
	}

	public boolean analyzePcodeOp(PcodeOp pcodeOp, Graph graph) {
//		String outStr = toString(pcodeOp, currentProgram.getLanguage()) + " " + pcodeOp.getSeqnum().toString();
//		DebugUtil.print(outStr);
		graph.changed = false;
		switch (pcodeOp.getOpcode()) {
		case PcodeOp.UNIMPLEMENTED:
			break;
		case PcodeOp.CAST:
		case PcodeOp.INDIRECT:
			// input0 is copied to output, but the value may be altered in an indirect way
			// by the operation referred to by input1
			// so need to view it as copy. And the stack value need to be updated if shown
			// in the output
			if (pcodeOp.getOutput() == pcodeOp.getInput(0))
				break;
		case PcodeOp.INT_ZEXT:
		case PcodeOp.INT_SEXT:
		case PcodeOp.COPY:
			Pair<Varnode, Long> newVarRelation = new Pair<Varnode, Long>(pcodeOp.getInput(0), 0L);
			graph.setRelation(pcodeOp.getOutput(), newVarRelation);
			Cell c1 = graph.getCell(pcodeOp.getInput(0));
			Cell c2 = graph.getCell(pcodeOp.getOutput());
			if (propagateTaint && c2.hasTaintedInEdge())
				System.err.println("Vul found at offset " + pcodeOp.getSeqnum().getTarget().toString() + " in "
						+ currentProgram.getExecutablePath());

			break;
		case PcodeOp.LOAD:
			Cell mem = graph.getCell(pcodeOp.getInput(1));
			Cell out = null;
			if (mem.getOutEdges() != null) {
				out = mem.getOutEdges();
				out.addInEvEdges(pcodeOp.getOutput());
				graph.setEv(pcodeOp.getOutput(), out);
			} else {
				out = graph.getCell(pcodeOp.getOutput());
				mem.addOutEdges(out);
			}
			mem = graph.getCell(pcodeOp.getInput(1));
			mem.setReadFunc(graph.getF());
			mem.addMemAccessInstr(pcodeOp.getSeqnum().getTarget());
			graph.addMemAccessInstrMap(pcodeOp.getSeqnum().getTarget(), mem);
			if (pcodeOp.getOutput() != null && pcodeOp.getOutput().getHigh() != null) {
				DataType dt = pcodeOp.getOutput().getHigh().getDataType();
				if (dt != null && !(dt instanceof DefaultDataType)) {
					mem.setAccessDataType(dt);
				}
			}
			break;
		case PcodeOp.STORE:
			mem = graph.getCell(pcodeOp.getInput(1));
			if (propagateTaint && mem.isTainted())
				System.err.println("Vul found at offset " + pcodeOp.getSeqnum().getTarget().toString() + " in "
						+ currentProgram.getExecutablePath());

			mem.setWriteFunc(graph.getF());
			mem.addMemAccessInstr(pcodeOp.getSeqnum().getTarget());
			graph.addMemAccessInstrMap(pcodeOp.getSeqnum().getTarget(), mem);
			Cell val = graph.getCell(pcodeOp.getInput(2));
			mem.addOutEdges(val);
			if (pcodeOp.getInput(2).getHigh() != null) {
				DataType dt = pcodeOp.getInput(2).getHigh().getDataType();
				if (dt != null && !(dt instanceof DefaultDataType)) {
					mem.setAccessDataType(dt);
				}
			}
			break;
		case PcodeOp.BRANCH:
			break;
		case PcodeOp.CBRANCH:
//			String cond = mstate.getVnodeValue(pcodeOp.getInput(1), true).toString();
//			mstate.addConditions(pcodeOp.getSeqnum(), cond);
			break;
		case PcodeOp.BRANCHIND:
			break;
		case PcodeOp.CALL:
			Address addr = pcodeOp.getInput(0).getAddress();
			Function fp = this.currentProgram.getFunctionManager().getFunctionAt(addr);
			if (fp != null
					&& (fp.getName().equals("<EXTERNAL>::malloc") || fp.getName().equals("<EXTERNAL>::calloc")
							|| fp.getName().equals("<EXTERNAL>::realloc") || fp.getName().equals("malloc")
							|| fp.getName().equals("calloc") || fp.getName().equals("realloc"))
					&& pcodeOp.getOutput() != null) {
				out = graph.getCell(pcodeOp.getOutput());
				if (fp.getName().contains("malloc") && pcodeOp.getInput(1) != null
						&& pcodeOp.getInput(1).isConstant()) {
				out.getParent().setSize(boundedObjectSize(pcodeOp.getInput(1).getOffset()));
				}
				if (fp.getName().contains("calloc") && pcodeOp.getInput(1) != null && pcodeOp.getInput(1).isConstant()
						&& pcodeOp.getInput(2) != null && pcodeOp.getInput(2).isConstant()) {
					out.getParent()
						.setSize(boundedObjectProduct(pcodeOp.getInput(1).getOffset(), pcodeOp.getInput(2).getOffset()));
				}
				if (fp.getName().contains("realloc") && pcodeOp.getInput(2) != null
						&& pcodeOp.getInput(2).isConstant()) {
				out.getParent().setSize(boundedObjectSize(pcodeOp.getInput(2).getOffset()));
				}
				out.getParent().setOnHeap(true);
				out.getParent().addLocations(
						new Pair<String, Long>("H_" + pcodeOp.getSeqnum().getTarget().toString(), (long) 0));
				break;
			}
			if (fp != null && fp.getName().contains("memcpy") && pcodeOp.getInputs().length >= 3) {
				c1 = graph.getCell(pcodeOp.getInput(1));
				c2 = graph.getCell(pcodeOp.getInput(2));
				c1.merge(c2);
				break;
			}
			ArrayList<Cell> callargs = new ArrayList<Cell>();
			for (int i = 1; i < pcodeOp.getNumInputs(); ++i) {
				Cell argCell = graph.getCell(pcodeOp.getInput(i));

				// for NPD
				Varnode arg = pcodeOp.getInput(i);
				if (arg.getHigh() != null && arg.getHigh().getDataType() != null
						&& arg.getHigh().getDataType().equals(PointerDataType.dataType)) {
					argCell.addMemAccessInstr(pcodeOp.getSeqnum().getTarget());
					graph.addMemAccessInstrMap(pcodeOp.getSeqnum().getTarget(), argCell);
				}
				callargs.add(argCell);
			}
			Cell func = graph.getCell(pcodeOp.getInput(0));
			func.addPointers(addr);
			Cell ret = graph.getCell(pcodeOp.getOutput());
			CallSiteNode oldCSite = graph.getCallNodes(pcodeOp.getSeqnum().getTarget());
			if (oldCSite != null) {
				oldCSite.update(ret, func, callargs);
			} else {
				CallSiteNode csite = new CallSiteNode(ret, func, callargs, pcodeOp.getSeqnum().getTarget(), graph);
				graph.addCallNodes(pcodeOp.getSeqnum().getTarget(), csite);
			}
			break;
		case PcodeOp.CALLIND:
			callargs = new ArrayList<Cell>();
			for (int i = 1; i < pcodeOp.getNumInputs(); ++i) {
				Cell arg = graph.getCell(pcodeOp.getInput(i));
				callargs.add(arg);
			}

			func = graph.getCell(pcodeOp.getInput(0));
			graph.hasIndirectCallee = true;
			if (propagateTaint && func.isTainted())
				System.err.println("Vul found at offset " + pcodeOp.getSeqnum().getTarget().toString() + " in "
						+ currentProgram.getExecutablePath());
//			else if (propagateTaint && func.getParent().isGlobal() && func.getWriteFunc().size() == 0)
//				System.err.print("Vul found at offset " + pcodeOp.getSeqnum().getTarget().toString());

			// this address could be resolved within current function
			List<Function> targets = new ArrayList<>();
			HashSet<Address> addrs = new HashSet<Address>();
			addrs.addAll(func.getPossiblePointers());
			for (Address funcAddr : addrs) {
				funcAddr = asMemoryAddress(currentProgram, funcAddr);
				if (funcAddr == null)
					continue;
				fp = this.currentProgram.getFunctionManager().getFunctionAt(funcAddr);

				if (fp != null) {
					targets.add(fp);
					Instruction instr = currentProgram.getListing().getInstructionAt(pcodeOp.getSeqnum().getTarget());
					if (instr == null)
						continue;
					instr.addOperandReference(0, funcAddr, RefType.COMPUTED_CALL, SourceType.USER_DEFINED);
				} else {
					func.getPossiblePointers().remove(funcAddr);
				}
			}

			ret = graph.getCell(pcodeOp.getOutput());
			oldCSite = graph.getCallNodes(pcodeOp.getSeqnum().getTarget());
			CallSiteNode csite;
			if (oldCSite != null) {
				oldCSite.update(ret, func, callargs);
				csite = oldCSite;
			} else {
				csite = new CallSiteNode(ret, func, callargs, pcodeOp.getSeqnum().getTarget(), graph);
				csite.isIndirect = true;
				csite.numIndirectCall = 1;
				if (pcodeOp.getInput(0).getAddress().isMemoryAddress())
					csite.isGlobalAddr = true;
				graph.addCallNodes(pcodeOp.getSeqnum().getTarget(), csite);
				String tokens = graph.getMapping().get(pcodeOp).get(0).getLineParent().toString();
				csite.setTokens(tokens);
				try {
					BufferedWriter outf = new BufferedWriter(
							new OutputStreamWriter(new FileOutputStream(IndirectCallTargetResolving.targetPath, true)));
					outf.write(pcodeOp.getSeqnum().getTarget().toString() + "@" + tokens);
					outf.newLine();
					outf.close();
				} catch (Exception e) {
					// TODO Auto-generated catch block
					e.printStackTrace();
				}
			}

			List<Function> newlyResolvedTargets = new ArrayList<>();
			for (Function target : targets) {
				if (target != null && csite.addResolved(target.getEntryPoint()))
					newlyResolvedTargets.add(target);
			}
			if (!newlyResolvedTargets.isEmpty()) {
				try {
					BufferedWriter outf = new BufferedWriter(new OutputStreamWriter(
							new FileOutputStream(IndirectCallTargetResolving.outPath, true)));
					outf.write(JsonUtils.getResolvedCallTargetEntry(csite, newlyResolvedTargets).toJSONString());
					outf.newLine();
					outf.close();
				} catch (Exception e) {
					// TODO Auto-generated catch block
					e.printStackTrace();
				}
			}

			break;
		case PcodeOp.CALLOTHER:
			break;
		case PcodeOp.RETURN:
			graph.getCell(pcodeOp.getInput(1));
			graph.addRet(pcodeOp.getInput(1));
			break;
		case PcodeOp.FLOAT_EQUAL:
		case PcodeOp.FLOAT_NOTEQUAL:
		case PcodeOp.FLOAT_LESS:
		case PcodeOp.FLOAT_LESSEQUAL:
		case PcodeOp.INT_EQUAL:
		case PcodeOp.INT_NOTEQUAL:
		case PcodeOp.INT_SLESS:
		case PcodeOp.INT_SLESSEQUAL:
		case PcodeOp.INT_LESS:
		case PcodeOp.INT_LESSEQUAL:
			out = graph.getCell(pcodeOp.getOutput());
			if (out != null && out.getParent() != null)
				out.getParent().setIsConstant(true);
			break;
		case PcodeOp.PTRSUB:
			if (pcodeOp.getInput(0).isConstant() && pcodeOp.getInput(0).getOffset() == 0) {
				Address offset = pcodeOp.getInput(1).getAddress();
				Address memAddr = asMemoryAddress(currentProgram, offset);
				if (memAddr != null && (currentProgram.getListing().getDataAt(memAddr) != null
						|| isFuncPointer(memAddr, currentProgram) != null)) {
					Cell outCell = graph.getCell(pcodeOp.getOutput());
					outCell.addPointersWithLoading(memAddr);
					if (isFuncPointer(memAddr, currentProgram) != null) {
						outCell.getGraph().hasFuncPtr = true;
						if (outCell.getGraph().getF() != null)
							DebugUtil.print(outCell.getGraph().getF().toString() + " assign func pointer "
									+ memAddr.toString());
					}
					break;
				}
			}
		case PcodeOp.INT_ADD:
			Varnode vnode1 = pcodeOp.getInput(0);
			Varnode vnode2 = pcodeOp.getInput(1);
			Varnode onode = pcodeOp.getOutput();
			Cell cell1 = graph.getCell(vnode1);
			Cell cell2 = graph.getCell(vnode2);

			// if cell1 and cell2 stores normal constants, calculate them
			if (cell1 == null || cell1.getParent() == null || cell2 == null || cell2.getParent() == null)
				break; // guard: cells orphaned by merge, skip arithmetic analysis
			if (!cell1.getParent().isCollapsed() && !cell2.getParent().isCollapsed()
					&& cell1.getParent().getConstants() != null && cell2.getParent().getConstants() != null) {
				long offset1 = cell1.getParent().getConstants();
				long offset2 = cell2.getParent().getConstants();
				Cell outCell = graph.getCell(onode);
				outCell.getParent().addConstants(calculate(offset1, offset2, PcodeOp.INT_ADD,
						pcodeOp.getOutput().getSize()));
				break;
			}

			if (vnode1.isConstant()) {
				long offset = signExtend(parseScalar(vnode1.toString(currentProgram.getLanguage())), vnode1.getSize() * Byte.SIZE);
				graph.setRelation(onode, new Pair<Varnode, Long>(vnode2, offset));
			} else if (vnode2.isConstant()) {
				long offset = signExtend(parseScalar(vnode2.toString(currentProgram.getLanguage())), vnode2.getSize() * Byte.SIZE);
				graph.setRelation(onode, new Pair<Varnode, Long>(vnode1, offset));
			} else if (cell1.getParent().isCollapsed() && cell1.getParent().getConstants() == null) {
				// cell1 is collapsed but not storing constants
				graph.setRelation(onode, new Pair<Varnode, Long>(vnode1, 0L));
			} else if (cell2.getParent().isCollapsed() && cell2.getParent().getConstants() == null) {
				graph.setRelation(onode, new Pair<Varnode, Long>(vnode2, 0L));
			} else if (cell1.getParent().getConstants() != null) {
				// one of the value is known
				long offset = cell1.getParent().getConstants();
				graph.setRelation(onode, new Pair<Varnode, Long>(vnode2, offset));
			} else if (cell2.getParent().getConstants() != null) {
				long offset = cell2.getParent().getConstants();
				graph.setRelation(onode, new Pair<Varnode, Long>(vnode1, offset));
			} else if (cell2.getParent().getIsConstant() && cell2.getParent().isCollapsed()
					&& cell1.getGlobalAddrs().size() > 0) {
				// perform collapse for global arrays if + T
//				cell1.getParent().collapse(false);
				graph.setRelation(onode, new Pair<Varnode, Long>(vnode1, 0L));
				graph.getCell(onode).getParent().setArray(true);
			} else if (cell1.getParent().getIsConstant() && cell1.getParent().isCollapsed()
					&& cell2.getGlobalAddrs().size() > 0) {
//				cell2.getParent().collapse(false);
				graph.setRelation(onode, new Pair<Varnode, Long>(vnode2, 0L));
				graph.getCell(onode).getParent().setArray(true);
			} else if (cell1.getParent().getIsConstant() && cell2.getParent().getIsConstant()) {
				// cell1 and cell2 are both values (with value unknown)
				Cell outCell = graph.getCell(onode);
				outCell.getParent().setIsConstant(true);
			} else if (cell2.getParent().hasStride() || cell1.getParent().isArray()) {
				// if value is unknown, but it is a index of array, track at offset 0
				graph.setRelation(onode, new Pair<Varnode, Long>(vnode1, 0L));
				Cell outCell = graph.getCell(onode);
				outCell.getParent().setArray(true);
				outCell.getParent().setPossibleStride(cell2.getParent().getPossibleStride());
			} else if (cell1.getParent().hasStride() || cell2.getParent().isArray()) {
				graph.setRelation(onode, new Pair<Varnode, Long>(vnode2, 0L));
				Cell outCell = graph.getCell(onode);
				outCell.getParent().setArray(true);
				outCell.getParent().setPossibleStride(cell1.getParent().getPossibleStride());
//	
			}
			// TODO: other cases, the points-to relations are lost
			break;
		case PcodeOp.FLOAT_ADD:
		case PcodeOp.FLOAT_SUB:
		case PcodeOp.INT_CARRY:
		case PcodeOp.INT_SCARRY:
		case PcodeOp.INT_SBORROW:
			out = graph.getCell(pcodeOp.getOutput());
			if (out != null && out.getParent() != null)
				out.getParent().setIsConstant(true);
			break;
		case PcodeOp.INT_SUB:
			vnode1 = pcodeOp.getInput(0);
			vnode2 = pcodeOp.getInput(1);
			onode = pcodeOp.getOutput();
			cell2 = graph.getCell(vnode2);
			cell1 = graph.getCell(vnode1);
			if (cell1 == null || cell1.getParent() == null || cell2 == null || cell2.getParent() == null)
				break;
			if (cell1.getParent().getConstants() != null && cell2.getParent().getConstants() != null) {
				long offset1 = cell1.getParent().getConstants();
				long offset2 = cell2.getParent().getConstants();
				Cell outCell = graph.getCell(onode);
				outCell.getParent().addConstants(calculate(offset1, offset2, PcodeOp.INT_SUB,
						pcodeOp.getOutput().getSize()));
				break;
			}

			if (cell1.getParent().isCollapsed() && cell1.getParent().getConstants() == null) {
				graph.setRelation(onode, new Pair<Varnode, Long>(vnode1, 0L));
			} else if (cell2.getParent().getConstants() != null) {
				long offset = cell2.getParent().getConstants();
				if (offset == TOP)
					graph.setRelation(onode, new Pair<Varnode, Long>(vnode1, TOP));
				else
					graph.setRelation(onode, new Pair<Varnode, Long>(vnode1,
						calculate(0, offset, PcodeOp.INT_SUB, pcodeOp.getOutput().getSize())));
				graph.getCell(vnode1);
			}
			break;
		case PcodeOp.BOOL_AND:
		case PcodeOp.BOOL_OR:
			vnode1 = pcodeOp.getInput(0);
			vnode2 = pcodeOp.getInput(1);
			onode = pcodeOp.getOutput();
			cell1 = graph.getCell(vnode1);
			cell2 = graph.getCell(vnode2);
			Cell outCell = graph.getCell(onode);
			if (cell1 != null && cell1.getParent() != null) cell1.getParent().setIsConstant(true);
			if (cell2 != null && cell2.getParent() != null) cell2.getParent().setIsConstant(true);
			if (outCell != null && outCell.getParent() != null) outCell.getParent().setIsConstant(true);
			break;
		case PcodeOp.PIECE: {
			// Treat concatenated partial values as values.
			Cell leftCell = graph.getCell(pcodeOp.getInput(0));
			Cell rightCell = graph.getCell(pcodeOp.getInput(1));
			Cell outputCell = graph.getCell(pcodeOp.getOutput());
			if (leftCell != null && leftCell.getParent() != null)
				leftCell.getParent().setIsConstant(true);
			if (rightCell != null && rightCell.getParent() != null)
				rightCell.getParent().setIsConstant(true);
			if (outputCell != null && outputCell.getParent() != null)
				outputCell.getParent().setIsConstant(true);
			break;
		}
		case PcodeOp.SUBPIECE: {
			Cell sourceCell = graph.getCell(pcodeOp.getInput(0));
			Cell outputCell = graph.getCell(pcodeOp.getOutput());
			if (sourceCell != null && sourceCell.getParent() != null)
				sourceCell.getParent().setIsConstant(true);
			if (outputCell != null && outputCell.getParent() != null)
				outputCell.getParent().setIsConstant(true);
			break;
		}
		case PcodeOp.BOOL_NEGATE:
		case PcodeOp.INT_NEGATE:
		case PcodeOp.INT_2COMP:
		case PcodeOp.FLOAT_NEG:
		case PcodeOp.FLOAT_NAN:
		case PcodeOp.FLOAT_ABS:
		case PcodeOp.FLOAT_SQRT:
		case PcodeOp.FLOAT_INT2FLOAT:
		case PcodeOp.FLOAT_FLOAT2FLOAT:
		case PcodeOp.FLOAT_TRUNC:
		case PcodeOp.FLOAT_CEIL:
		case PcodeOp.FLOAT_FLOOR:
		case PcodeOp.FLOAT_ROUND:
			vnode1 = pcodeOp.getInput(0);
			onode = pcodeOp.getOutput();
			cell1 = graph.getCell(vnode1);
			outCell = graph.getCell(onode);
			if (cell1 != null && cell1.getParent() != null) cell1.getParent().setIsConstant(true);
			if (outCell != null && outCell.getParent() != null) outCell.getParent().setIsConstant(true);
			if (cell1 != null && cell1.getParent() != null && cell1.getParent().hasStride()
					&& outCell != null && outCell.getParent() != null)
				outCell.getParent().setPossibleStride(cell1.getParent().getPossibleStride());
			break;
		case PcodeOp.BOOL_XOR:
		case PcodeOp.INT_XOR:
		case PcodeOp.INT_LEFT:
		case PcodeOp.INT_RIGHT:
		case PcodeOp.INT_SRIGHT:
		case PcodeOp.INT_AND:
		case PcodeOp.INT_OR:
		case PcodeOp.INT_MULT:
		case PcodeOp.INT_DIV:
		case PcodeOp.INT_SDIV:
		case PcodeOp.INT_REM:
		case PcodeOp.INT_SREM:
			vnode1 = pcodeOp.getInput(0);
			vnode2 = pcodeOp.getInput(1);
			onode = pcodeOp.getOutput();
			cell1 = graph.getCell(vnode1);
			cell2 = graph.getCell(vnode2);
			if (cell1 == null || cell1.getParent() == null || cell2 == null || cell2.getParent() == null)
				break;
			cell1.getParent().setIsConstant(true);
			cell2.getParent().setIsConstant(true);

			// if cell1 and cell2 stores normal constants, calculate them
			if (cell1.getParent().getConstants() != null && cell2.getParent().getConstants() != null) {
				long offset1 = cell1.getParent().getConstants();
				long offset2 = cell2.getParent().getConstants();
				outCell = graph.getCell(onode);
				outCell.getParent().setIsConstant(true);
				if (cell1.getParent().isCollapsed() || cell2.getParent().isCollapsed())
					outCell.getParent().collapse(true);
				else
					outCell.getParent().addConstants(calculate(offset1, offset2, pcodeOp.getOpcode(),
							pcodeOp.getOutput().getSize()));
			} else {
				outCell = graph.getCell(onode);
				outCell.getParent().setIsConstant(true);
				// multiplication implies a stride
				if (pcodeOp.getOpcode() == PcodeOp.INT_MULT) {
					if (cell1.getParent().getConstants() != null)
						setPossibleStrideIfBounded(outCell.getParent(), cell1.getParent().getConstants());
					else if (cell2.getParent().getConstants() != null)
						setPossibleStrideIfBounded(outCell.getParent(), cell2.getParent().getConstants());
				}
			}

			break;
		case PcodeOp.FLOAT_MULT:
		case PcodeOp.FLOAT_DIV:
			vnode1 = pcodeOp.getInput(0);
			vnode2 = pcodeOp.getInput(1);
			cell1 = graph.getCell(vnode1);
			cell2 = graph.getCell(vnode2);
			outCell = graph.getCell(pcodeOp.getOutput());
			if (cell1 != null && cell1.getParent() != null)
				cell1.getParent().setIsConstant(true);
			if (cell2 != null && cell2.getParent() != null)
				cell2.getParent().setIsConstant(true);
			if (outCell != null && outCell.getParent() != null)
				outCell.getParent().setIsConstant(true);
			break;
		case PcodeOp.MULTIEQUAL:
			DSNode existNodes;
			boolean sameParent = true;
			out = graph.getCell(pcodeOp.getOutput());
			existNodes = out.getParent();
			boolean allIsConst = true;
			boolean allIsCharPtr = true;
			for (int i = 0; i < pcodeOp.getNumInputs(); i++) {
				if (graph.getEv(pcodeOp.getInput(i)) == null && !pcodeOp.getInput(i).getAddress().isMemoryAddress()) {
					// An unavailable input is unknown: it cannot establish a common type or parent.
					allIsConst = false;
					allIsCharPtr = false;
					sameParent = false;
					out.isLoopVariant = true;
					continue;
				}
				Cell input = graph.getCell(pcodeOp.getInput(i));
				if (input == null || input.getParent() == null) {
					allIsConst = false;
					allIsCharPtr = false;
					sameParent = false;
					continue;
				}
				allIsConst &= input.getParent().getIsConstant();
				allIsCharPtr &= input.getParent().isCharPointer();
				if (existNodes != input.getParent())
					sameParent = false;
			}
			out = graph.getCell(pcodeOp.getOutput()); // re-fetch in case it was orphaned by a merge
			if (allIsConst && out != null && out.getParent() != null)
				out.getParent().setIsConstant(true);
			if (allIsCharPtr && out != null && out.getParent() != null)
				out.getParent().setCharPointer(true);

			for (int i = 0; i < pcodeOp.getNumInputs(); i++) {
				out = graph.getCell(pcodeOp.getOutput());
				Varnode vi = pcodeOp.getInput(i);
				if (graph.getEv(vi) == null) {
					continue;
				}
				Cell input = graph.getCell(vi);

				// set the stride of out if possible
				if (out != null && out.getParent() != null && input != null && input.getParent() != null
						&& out.isLoopVariant && sameParent && allIsConst && !out.getParent().hasStride()) {
					Long oldValue = out.getParent().getConstants();
					Long newValue = input.getParent().getConstants();
					if (oldValue != null && newValue != null && !oldValue.equals(newValue)) {
						try {
							long stride = Math.abs(Math.subtractExact(newValue, oldValue));
							setPossibleStrideIfBounded(out.getParent(), stride);
						} catch (ArithmeticException ignored) {
							// The stride is outside the bounded object-layout range.
						}
					}
				}
				if (out != null) {
					out.merge(input);
				}
			}

			break;
		case PcodeOp.PTRADD:
			vnode1 = pcodeOp.getInput(0);
			vnode2 = pcodeOp.getInput(1);
			Varnode vnode3 = pcodeOp.getInput(2);
			onode = pcodeOp.getOutput();
			cell2 = graph.getCell(vnode2);
			Cell cell3 = graph.getCell(vnode3);
			cell1 = graph.getCell(vnode1);
			if (cell2.getParent() != null) cell2.getParent().setIsConstant(true);
			if (cell3.getParent() != null) cell3.getParent().setIsConstant(true);
			if (cell2.getParent() != null && cell3.getParent() != null
					&& cell2.getParent().getConstants() != null && cell3.getParent().getConstants() != null) {
				// do not set collapse here because ghidra may make mistakes identifying arrays
				long offset = cell2.getParent().getConstants();
				long offset2 = cell3.getParent().getConstants();
				if (offset == TOP || offset2 == TOP)
					graph.setRelation(onode, new Pair<Varnode, Long>(vnode1, TOP));
				else
					graph.setRelation(onode, new Pair<Varnode, Long>(vnode1,
							calculate(offset, offset2, PcodeOp.INT_MULT, onode.getSize())));
				graph.getCell(vnode1);
			} else {
				// if one of the value is unknown, outCell is an array
				graph.setRelation(onode, new Pair<Varnode, Long>(vnode1, 0L));
				outCell = graph.getCell(onode);
				if (outCell.getParent() != null) outCell.getParent().setArray(true);
				if (cell1.getParent() != null) cell1.getParent().setArray(true);
			}

			if (cell3.getParent() != null && cell3.getParent().getConstants() != null) {
				long offset2 = cell3.getParent().getConstants();
				Cell vnode1Cell = graph.getCell(vnode1);
				if (vnode1Cell != null && vnode1Cell.getParent() != null)
					setPossibleStrideIfBounded(vnode1Cell.getParent(), offset2);
			}
			break;
		case PcodeOp.CPOOLREF:
		case PcodeOp.NEW:
		default:

		}
		if (graph.changed) {
			return true;
		}
		return false;
	}

	private void setPossibleStrideIfBounded(DSNode node, long stride) {
		if (stride >= Integer.MIN_VALUE && stride <= Integer.MAX_VALUE)
			node.setPossibleStride((int) stride);
	}

	private int boundedObjectSize(long size) {
		if (size <= 0)
			return 0;
		return size > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) size;
	}

	private int boundedObjectProduct(long left, long right) {
		try {
			return boundedObjectSize(Math.multiplyExact(left, right));
		} catch (ArithmeticException ignored) {
			return Integer.MAX_VALUE;
		}
	}

	private long calculate(long offset1, long offset2, int opcode, int outputSize) {
		int bitWidth = Math.min(Long.SIZE, Math.max(1, outputSize * Byte.SIZE));
		long mask = bitWidth == Long.SIZE ? -1L : (1L << bitWidth) - 1;
		long unsigned1 = offset1 & mask;
		long unsigned2 = offset2 & mask;
		long shiftAmount = offset2;
		long signed1 = signExtend(offset1, bitWidth);
		long signed2 = signExtend(offset2, bitWidth);
		long result;

		switch (opcode) {
		case PcodeOp.INT_ADD:
			result = unsigned1 + unsigned2;
			break;
		case PcodeOp.INT_SUB:
			result = unsigned1 - unsigned2;
			break;
		case PcodeOp.BOOL_XOR:
			return (unsigned1 != 0) != (unsigned2 != 0) ? 1 : 0;
		case PcodeOp.INT_XOR:
			result = unsigned1 ^ unsigned2;
			break;
		case PcodeOp.INT_LEFT:
			result = shiftAmount >= bitWidth ? 0 : unsigned1 << (int) shiftAmount;
			break;
		case PcodeOp.INT_RIGHT:
			result = shiftAmount >= bitWidth ? 0 : unsigned1 >>> (int) shiftAmount;
			break;
		case PcodeOp.INT_SRIGHT:
			result = shiftAmount >= bitWidth ? (signed1 < 0 ? -1 : 0) : signed1 >> (int) shiftAmount;
			break;
		case PcodeOp.INT_AND:
			result = unsigned1 & unsigned2;
			break;
		case PcodeOp.INT_OR:
			result = unsigned1 | unsigned2;
			break;
		case PcodeOp.INT_MULT:
			result = unsigned1 * unsigned2;
			break;
		case PcodeOp.INT_DIV:
			result = unsigned2 == 0 ? 0 : unsigned1 / unsigned2;
			break;
		case PcodeOp.INT_SDIV:
			result = signed2 == 0 ? 0 : signed1 / signed2;
			break;
		case PcodeOp.INT_REM:
			result = unsigned2 == 0 ? 0 : unsigned1 % unsigned2;
			break;
		case PcodeOp.INT_SREM:
			result = signed2 == 0 ? 0 : signed1 % signed2;
			break;
		default:
			return 0;
		}
		return signExtend(result & mask, bitWidth);
	}

	private long signExtend(long value, int bitWidth) {
		if (bitWidth >= Long.SIZE)
			return value;
		long mask = (1L << bitWidth) - 1;
		long narrowed = value & mask;
		long signBit = 1L << (bitWidth - 1);
		return (narrowed ^ signBit) - signBit;
	}

	public void resolveCallee(Graph caller, Function callee, CallSiteNode cs) {
		Map<DSNode, DSNode> isomorphism = new IdentityHashMap<DSNode, DSNode>();
		caller.cloneGraphIntoThis(allBUGraphs.get(callee), callee, cs, isomorphism);
		Address loc = cs.getLoc();
	}

	public void processSCC(TreeSet<Function> scc, ArrayList<Function> stk, HashMap<Function, Integer> val,
			HashMap<Function, Integer> low, HashMap<Function, Boolean> inStack) {
		boolean newResolvedCallsite = false;
		int count = 0;
		for (int id : val.values()) {
			if (id != -1)
				count += 1;
		}
		System.out.printf("bottom up: %.2f\n", (float) count / val.size());
		DebugUtil.print("Process SCC: " + scc.toString());

		int sccsLen = sccs.size();
		if (sccsLen > 0 && scc.containsAll(sccs.get(sccsLen - 1)))
			sccs.add(sccsLen - 1, scc);
		else
			sccs.add(scc);

		// merged the callees of all functions in scc
		for (Function f : scc) {
			Graph g = allBUGraphs.get(f);
			if (g == null)
				continue;
			TreeSet<CallSiteNode> clonedcs = new TreeSet<CallSiteNode>();
			for (CallSiteNode cs : sortedByKey(g.getCallNodes())) {
				if (!cs.getResolved() && cs.getFunc() != null && cs.getFunc().getParent() != null) {
					TreeSet<Address> allAddr = new TreeSet<Address>(ADDR_ASC);
					allAddr.addAll(cs.getFunc().getPossiblePointers());
					for (Address funcAddr : allAddr) {
						funcAddr = asMemoryAddress(currentProgram, funcAddr);
						if (funcAddr == null)
							continue;
						Function fp = this.currentProgram.getFunctionManager().getFunctionAt(funcAddr);
						if (fp != null && !scc.contains(fp) && allBUGraphs.get(fp) != null) {
							clonedcs.add(cs);
						}
					}
				}
			}
			for (CallSiteNode cs : clonedcs) {
				TreeSet<Address> allAddr = new TreeSet<Address>(ADDR_ASC);
				allAddr.addAll(cs.getFunc().getPossiblePointers());
				for (Address funcAddr : allAddr) {
					funcAddr = asMemoryAddress(currentProgram, funcAddr);
					if (funcAddr == null)
						continue;
					Function fp = this.currentProgram.getFunctionManager().getFunctionAt(funcAddr);
					Graph callee = allBUGraphs.get(fp);
					if (fp != null && !scc.contains(fp) && callee != null) {
						if ((allAddr.size() > 1 && !callee.hasFuncPtr && !callee.hasIndirectCallee)
								|| allAddr.size() > 100) {
							DebugUtil.print("skip callee " + fp.toString() + " for " + f.toString());
							continue;
						}
						resolveCallee(g, fp, cs);
//						cs.addResolved(funcAddr);
						cs.setResolved(true);

					}
				}
			}
			if (g.resolvedNewCallSite) {
				newResolvedCallsite = true;
			}
		}

		// merged into a complete scc graph and merge intra-callsites
		Iterator<Function> sccIter = scc.iterator();
		Function selected = sccIter.next();
		Graph sccgraph = allBUGraphs.get(selected);
		while (sccgraph == null) {
			DebugUtil.print(selected.toString() + " has no BUGraph");
			if (!sccIter.hasNext())
				return;
			selected = sccIter.next();
			sccgraph = allBUGraphs.get(selected);
		}
		DebugUtil.print("Intra-SCC, select " + selected.toString());
		for (Function f : scc)
			sccgraph.funcArgMap.put(f, null);
		Map<DSNode, DSNode> isomorphism = new IdentityHashMap<DSNode, DSNode>();
		ArrayList<CallSiteNode> allCallSite = new ArrayList<CallSiteNode>();
		for (CallSiteNode cs : sortedByKey(sccgraph.getCallNodes())) {
			if (!cs.getResolved() && cs.getFunc() != null && cs.getFunc().getParent() != null) {
				allCallSite.add(cs);
				DebugUtil.print("Intra-SCC, added " + cs.toString());
			}
		}

		TreeSet<Address> visitedCS = new TreeSet<Address>(ADDR_ASC);
		while (allCallSite.size() > 0) {
			CallSiteNode cs = allCallSite.remove(0);
			if (visitedCS.contains(cs.getLoc())) {
				cs.setResolved(true);
				continue;
			}
			visitedCS.add(cs.getLoc());
			// start to merge at cs
			if (cs.getFunc().getParent() != null) {
				TreeSet<Address> ptrs = new TreeSet<Address>(ADDR_ASC);
				for (Address funcAddr : cs.getFunc().getPossiblePointers()) {
					funcAddr = asMemoryAddress(currentProgram, funcAddr);
					if (funcAddr == null)
						continue;
					Function fp = this.currentProgram.getFunctionManager().getFunctionAt(funcAddr);
					if (fp != null && scc.contains(fp) && allBUGraphs.get(fp) != null) {
						ptrs.add(funcAddr);
					}
				}
				for (Address funcAddr : ptrs) {
					Function fp = this.currentProgram.getFunctionManager().getFunctionAt(funcAddr);
					if (fp != null && scc.contains(fp) && allBUGraphs.get(fp) != null) {
						// clone callee to the scc graph
						Graph callee = allBUGraphs.get(fp);
						sccgraph.cloneGraphIntoThis(callee, fp, cs, isomorphism);
						cs.setResolved(true);

						// add the callee's unresolved callsite into queue
						for (CallSiteNode cs2 : sortedByKey(sccgraph.getCallNodes())) {
							if (!cs2.getResolved() && cs2.getFunc() != null && cs2.getFunc().getParent() != null) {
								allCallSite.add(cs2);
							}
						}

						// update the entry of callee in scc
						if (sccgraph.getF() != fp)
							if (sccgraph.funcArgMap.get(fp) == null) {
								sccgraph.funcArgMap.put(fp, cs);
							} else {
								// we are context-insensitive within the scc, all the callsites to f will be
								// merged
								CallSiteNode exist = sccgraph.funcArgMap.get(fp);
								exist.setResolved(true);
								sccgraph.mergeCallSite(exist, cs);
								cs = exist;
								if (allCallSite.contains(cs)) {
									int index = allCallSite.indexOf(cs);
									allCallSite.set(index, exist);
								}
							}
//						sccgraph.getCallNodes().remove(loc);
//						cs.addResolved(funcAddr);
						cs.setResolved(true);
						if (sccgraph.resolvedNewCallSite) {
							newResolvedCallsite = true;
						}
						allBUGraphs.put(fp, sccgraph);
					}
				}
			}

		}

		// new resolvable call sites
		if (newResolvedCallsite) {
			Function f = null;
			Iterator<Function> iter = scc.iterator();
			while (iter.hasNext()) {
				f = iter.next();
				val.put(f, -1);
				DebugUtil.print("unvisit " + f.toString());
				low.put(f, -1);
				if (allBUGraphs.get(f) == null)
					continue;
				allBUGraphs.get(f).resolvedNewCallSite = false;
			}
			if (f != null)
				tarjanVisitNode(f, inStack, low, val, stk);
		}
	}

	public Set<Reference> getReferencesFromBody(Function caller, TaskMonitor monitor) {
		Set<Reference> set = new HashSet<>();
		ReferenceManager referenceManager = currentProgram.getReferenceManager();
		AddressSetView addresses = caller.getBody();
		AddressIterator addressIterator = addresses.getAddresses(true);
		while (addressIterator.hasNext()) {
			if (monitor.isCancelled()) {
				return set;
			}
			Address address = addressIterator.next();
			Reference[] referencesFrom = referenceManager.getReferencesFrom(address);
			if (referencesFrom != null) {
				for (Reference reference : referencesFrom) {
					set.add(reference);
				}
			}
		}
		return set;
	}

	public Set<Function> getCalledFunctions(Function caller, TaskMonitor monitor) {
		monitor = TaskMonitor.dummyIfNull(monitor);
		Set<Function> set = new HashSet<>();
		Set<Reference> references = getReferencesFromBody(caller, monitor);

		for (Reference reference : references) {
			if (monitor.isCancelled()) {
				return set;
			}
			if (reference.getReferenceType().isData())
				continue;
			Address toAddress = reference.getToAddress();
			Function calledFunction = currentProgram.getFunctionManager().getFunctionAt(toAddress);
			if (calledFunction != null) {
				set.add(calledFunction);
			}

		}
		return set;
	}

	private void printHeapUsage(String phase) {
		long usedBytes = Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
		System.out.printf("heap %s: %d MiB (%d bytes)\n", phase,
				usedBytes / (1024 * 1024), usedBytes);
	}

	public void bottomUpAnalysis(ArrayList<Function> functionList) {
		HashMap<Function, Integer> val = new HashMap<Function, Integer>();
		HashMap<Function, Integer> low = new HashMap<Function, Integer>();
		HashMap<Function, Boolean> inStack = new HashMap<Function, Boolean>();
		ArrayList<Function> stack = new ArrayList<Function>();
		for (Function func : functionList) {
			if (singleEntry && func.getCallingFunctions(monitor).size() == 0 && !targetFuncSuperSet.contains(func)) {
				DebugUtil.print("skip bottom-up for function " + func.getName());
				continue;
			}
			val.put(func, -1);
			low.put(func, -1);
			inStack.put(func, false);
			allBUGraphs.put(func, allLocalGraphs.get(func));
		}

		for (Function func : functionList) {
			if (val.containsKey(func) && val.get(func) == -1) {
				tarjanVisitNode(func, inStack, low, val, stack);
			}
		}

	}

	/** Propagate caller context into resolved callees after bottom-up analysis. */
	public void topDownAnalysis() {
		for (int i = sccs.size() - 1; i >= 0; i--) {
			TreeSet<Function> scc = sccs.get(i);
			for (Function f : scc) {
				Graph graph = allBUGraphs.get(f);
				if (graph == null)
					continue;

				ArrayList<CallSiteNode> callSites = new ArrayList<>(graph.getCallNodes().values());
				callSites.sort(Comparator.comparing(CallSiteNode::getLoc, ADDR_ASC));
				for (CallSiteNode callSite : callSites) {
					if (!callSite.getResolved() || callSite.getFunc() == null
							|| callSite.getFunc().getParent() == null || callSite.getCallPath().size() != 1)
						continue;

					TreeSet<Address> targetAddresses = new TreeSet<>(ADDR_ASC);
					targetAddresses.addAll(callSite.getFunc().getPossiblePointers());
					for (Address targetAddress : targetAddresses) {
						targetAddress = asMemoryAddress(currentProgram, targetAddress);
						if (targetAddress == null)
							continue;
						Function callee = currentProgram.getFunctionManager().getFunctionAt(targetAddress);
						if (callee != null && !scc.contains(callee))
							resolveCaller(graph, callee, callSite);
					}
				}
			}
		}
	}

	private void resolveCaller(Graph caller, Function calleeFunction, CallSiteNode callSite) {
		Graph callee = allBUGraphs.get(calleeFunction);
		if (callee == null)
			return;
		callee.cloneCallerGraphIntoThis(caller, calleeFunction, callSite,
				new IdentityHashMap<DSNode, DSNode>());
	}

	public void tarjanVisitNode(Function f, HashMap<Function, Boolean> inStack, HashMap<Function, Integer> low,
			HashMap<Function, Integer> val, ArrayList<Function> stk) {
		val.put(f, nextId);
		DebugUtil.print("tarjanVisitNode " + f.toString());
		low.put(f, nextId);
		nextId += 1;
		inStack.put(f, true);
		stk.add(f);

		Graph g = allBUGraphs.get(f);
		TreeSet<Function> callees = new TreeSet<Function>(FUNC_BY_ENTRY);

		if (g != null) {
			DebugUtil.print("# of getCallNodes: " + String.valueOf(g.getCallNodes().values().size()));
			for (CallSiteNode cs : sortedByKey(g.getCallNodes())) {
				DebugUtil.print(cs.toString());
				if (cs.getFunc() != null && cs.getFunc().getParent() != null) {
					TreeSet<Address> allAddr = new TreeSet<Address>(ADDR_ASC);
					allAddr.addAll(cs.getFunc().getPossiblePointers());
					DebugUtil.print(allAddr.toString());
					for (Address funcAddr : allAddr) {
						funcAddr = asMemoryAddress(currentProgram, funcAddr);
						if (funcAddr == null)
							continue;
						Function fp = this.currentProgram.getFunctionManager().getFunctionAt(funcAddr);
						if (fp != null) {
							callees.add(fp);
						}
					}
				}
			}
		} else
			callees.addAll(f.getCalledFunctions(monitor));

		for (Function callee : callees) {
			DebugUtil.print("callee: " + callee.getName());
			if (!val.containsKey(callee))
				continue;
			if (val.get(callee) == -1) {
				tarjanVisitNode(callee, inStack, low, val, stk);
				low.put(f, low.get(f) < low.get(callee) ? low.get(f) : low.get(callee));
			} else if (inStack.get(callee)) {
				low.put(f, low.get(f) < val.get(callee) ? low.get(f) : val.get(callee));
			}
		}

		if (low.get(f).intValue() == val.get(f).intValue()) {
			TreeSet<Function> scc = new TreeSet<Function>(FUNC_BY_ENTRY);
			while (true) {
				Function sccfunc = stk.remove(stk.size() - 1);
				scc.add(sccfunc);
				inStack.put(sccfunc, false);
				if (sccfunc == f)
					break;

			}
			processSCC(scc, stk, val, low, inStack);
		}
	}

	private void printCallsiteSummary() {
		// Merge duplicate indirect callsites across bottom-up graphs and SCC copies.
		TreeMap<Address, TreeSet<Address>> allIndirectCS = new TreeMap<>(ADDR_ASC);
		for (Graph g : allBUGraphs.values()) {
			if (g == null || g.getCallNodes() == null) continue;
			for (Map.Entry<Address, CallSiteNode> e : g.getCallNodes().entrySet()) {
				CallSiteNode cs = e.getValue();
				if (cs.isIndirect) {
					TreeSet<Address> targets = allIndirectCS.computeIfAbsent(cs.getLoc(),
							key -> new TreeSet<>(ADDR_ASC));
					targets.addAll(cs.getResolvedAddr());
				}
			}
		}

		int total = allIndirectCS.size();
		int resolved = 0;
		ArrayList<Address> unresolvedAddrs = new ArrayList<>();

		for (Address csAddr : allIndirectCS.keySet()) {
			if (!allIndirectCS.get(csAddr).isEmpty()) {
				resolved++;
			} else {
				unresolvedAddrs.add(csAddr);
			}
		}

		Collections.sort(unresolvedAddrs);
		System.out.printf("\n=== Callsite Summary (after top-down) ===\n");
		System.out.printf("Total indirect callsites : %d\n", total);
		System.out.printf("Resolved                 : %d\n", resolved);
		System.out.printf("Unresolved               : %d\n", total - resolved);
		if (!unresolvedAddrs.isEmpty()) {
			System.out.printf("Unresolved callsite addresses:\n");
			for (Address a : unresolvedAddrs) {
				System.out.printf("  %s\n", a.toString());
			}
		}
	}

	private void writeTypesToDatabase() {
		println("Writing inferred types to database...");
		for (Function func : allBUGraphs.keySet()) {
			DecompileResults dRes = decompileFunction(func);
			if (dRes == null || !dRes.decompileCompleted()) continue;
			HighFunction hf = dRes.getHighFunction();
			if (hf == null) continue;

			Graph g = allBUGraphs.get(func);
			ArrayList<Cell> argCells = g.getArgCell();

			for (int i = 0; i < argCells.size(); i++) {
				Cell c = argCells.get(i);
				if (c == null) continue;
				DSNode parent = c.getParent();
				if (parent == null) continue;

				// only process pointer args that point to a struct layout
				if (!parent.hasOut() && parent.getMembers().size() <= 1) continue;

				Pointer structPtrType;
				try {
					structPtrType = parent.getDataType(currentProgram);
				} catch (Exception | StackOverflowError e) {
					continue;
				}
				if (structPtrType == null) continue;

				HighSymbol paramSym = hf.getFunctionPrototype().getParam(i);
				if (paramSym == null || paramSym.getHighVariable() == null) continue;

				try {
					HighFunctionDBUtil.updateDBVariable(paramSym, null, structPtrType, SourceType.ANALYSIS);
				} catch (Exception e) {
					println("Failed to update param " + i + " of " + func.getName() + ": " + e.getMessage());
				}
			}
		}
	}

	private ArrayList<Cell> getSortedMemAccessCells(Address instruction) {
		ArrayList<Cell> cells = new ArrayList<>(allMemAccessInstrMap.getOrDefault(instruction, new HashSet<Cell>()));
		cells.sort(Comparator.nullsFirst(Comparator.comparingInt(Cell::getFieldOffset).thenComparing(Cell::toString)));
		return cells;
	}

	private void printMemAccess() {
		try (BufferedWriter out = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(memAccessPath, true)))) {
			for (Address instruction : new TreeSet<>(allMemAccessInstrMap.keySet())) {
				for (Cell cell : getSortedMemAccessCells(instruction)) {
					String location;
					if (cell != null && cell.getParent() != null) {
						DSNode node = cell.getParent();
						int field = cell.getFieldOffset();
						int offset = field - node.getMinOffset();
						location = "Mem Access " + instruction + " -> offset" + offset + " -> "
								+ node.getLocations();
						if (node.isArray() && conductCollapse) {
							ArrayList<Integer> offsets = new ArrayList<>(node.getMembers().keySet());
							Collections.sort(offsets);
							if (offsets.size() <= 1) {
								location += " -> " + node.getSize();
							} else if (node.hasStride()) {
								location += " -> " + node.getSize() + " -> " + node.getPossibleStride();
							} else {
								int index = offsets.indexOf(field);
								if (index >= 0 && index + 1 < offsets.size())
									location += " -> " + (offsets.get(index + 1) - field);
								else
									location += " -> " + (node.getSize() - field);
							}
						}
						if (node.getLocations().isEmpty())
							DebugUtil.print(location);
					} else {
						location = "Mem Access " + instruction + " -> offset 0 -> []";
					}
					out.write(location);
					out.newLine();
				}
			}
		} catch (IOException e) {
			throw new RuntimeException("Failed to write memory-access report", e);
		}
	}

	private void printH() {
		try (BufferedWriter out = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(hPath)))) {
			out.write("r,c,l,z");
			out.newLine();
			for (Address instruction : new TreeSet<>(allMemAccessInstrMap.keySet())) {
				for (Cell cell : getSortedMemAccessCells(instruction)) {
					if (cell == null || cell.getParent() == null)
						continue;
					DSNode node = cell.getParent();
					long offset = (long) cell.getFieldOffset() - node.getMinOffset();
					ArrayList<Pair<String, Long>> locations = new ArrayList<>(node.getLocations());
					locations.sort(Comparator.comparing(location -> location.toString()));
					for (Pair<String, Long> location : locations) {
						String value = location + ", " + offset + ", ";
						if (instruction.isConstantAddress())
							value += "const, " + Long.toHexString(instruction.getOffset());
						else if (instruction.isMemoryAddress())
							value += "mem, " + Long.toHexString(instruction.getOffset());
						out.write(value);
						out.newLine();
					}
				}
			}
		} catch (IOException e) {
			throw new RuntimeException("Failed to write H report", e);
		}
	}

	public void run() throws Exception {
		String[] scriptArgs = getScriptArgs();
		if (scriptArgs.length > 1) {
			throw new IllegalArgumentException("Usage: IndirectCallTargetResolving.java [output-directory]");
		}
		if (scriptArgs.length == 1) {
			Path outputDir = Paths.get(scriptArgs[0]).toAbsolutePath().normalize();
			Files.createDirectories(outputDir);
			Path decompiledDir = outputDir.resolve("decompiled");
			Files.createDirectories(decompiledDir);
			targetPath = outputDir.resolve("targets.txt").toString();
			outPath = outputDir.resolve("solved_copy.jsonl").toString();
			hPath = outputDir.resolve("H.csv").toString();
			memAccessPath = outputDir.resolve("mem_access.txt").toString();
			decompiledPath = decompiledDir.toString() + java.io.File.separator;
			GlobalRegion.dumpPath = outputDir.resolve("globalregion.txt").toString();
		}

		ApplyFunctionDataTypesCmd cmd = new ApplyFunctionDataTypesCmd(
			currentProgram.getDataTypeManager().getRootCategory(), null, SourceType.USER_DEFINED, true, false);
		cmd.applyTo(currentProgram); // if there is no function data types in debug symbol, this cmd has no effect
		
		globalRegion = new GlobalRegion(currentProgram, allLocalGraphs, allMemAccessInstrMap);
		
		this.decomplib = setUpDecompiler(this.currentProgram);
		if (!this.decomplib.openProgram(this.currentProgram)) {
			DebugUtil.printf("Decompiler error: %s\n", this.decomplib.getLastMessage());
			return;
		}

		BufferedWriter out = new BufferedWriter(
				new OutputStreamWriter(new FileOutputStream(IndirectCallTargetResolving.outPath)));
		out.close();
		out = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(IndirectCallTargetResolving.targetPath)));
		out.write(String.valueOf(currentProgram.getImageBase().getOffset()));
		out.newLine();
		out.close();
		out = new BufferedWriter(
				new OutputStreamWriter(new FileOutputStream(IndirectCallTargetResolving.decompiledPath + "/IRs.txt")));
		out.close();

		long start = System.currentTimeMillis();
		FunctionIterator functionManager = this.currentProgram.getFunctionManager().getFunctions(true);
		ArrayList<Function> funcList = new ArrayList<Function>();

		// normal routine
		out = new BufferedWriter(
				new OutputStreamWriter(new FileOutputStream(IndirectCallTargetResolving.memAccessPath)));
		for (Function func : functionManager) {
			out.write(Long.toHexString(func.getEntryPoint().getOffset()));
			out.newLine();
			funcList.add(func);
		}
		out.close();
		funcList.sort(FUNC_BY_ENTRY);

		// Preserve the original signatures: splitting aggregate arguments causes
		// unbounded growth in context-sensitive top-down graph copies.
		for (Function func : funcList) {
			System.out.printf("Found target function %s @ %s %s, %.2f\n",
					new Object[] { func.getName(), Long.toHexString(func.getEntryPoint().getOffset()),
							this.currentProgram.getName(), (double) (funcList.size()) });
			DebugUtil.print(func.getName());

			// local analysis phase
			analyzeLocalFuncs(func);
		}
		printHeapUsage("after local analysis");
		bottomUpAnalysis(funcList);
		printHeapUsage("after bottom-up analysis");
		System.out.printf("runtime: %ds\n", (System.currentTimeMillis() - start) / 1000);
		System.out.printf("memory %dM\n",
				(Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory()) / (1024 * 1024));

		if (conductTopDown) {
			topDownAnalysis();
		} else {
			System.out.println("Top-down analysis disabled by BINDSA_DISABLE_TOPDOWN=1");
		}
		printMemAccess();
		printH();
		printCallsiteSummary();
	}

	private void defineGlobalType() {
		SymbolTable symtab = this.currentProgram.getSymbolTable();
		MemoryBlock mem = currentProgram.getMemory().getBlock(".data");
		MemoryBlock bssmem = currentProgram.getMemory().getBlock(".bss");
		SymbolIterator symiter = symtab.getAllSymbols(true);
		HashMap<Address, Integer> datasize = new HashMap<Address, Integer>();
		Address lastAddr = null;
		int skip = 0;
		while (symiter.hasNext() && !this.monitor.isCancelled()) {
			Symbol sym = symiter.next();
			Address addr = sym.getAddress();
			if (!mem.contains(addr) && !bssmem.contains(addr))
				continue;
			Data data = this.currentProgram.getListing().getDataAt(addr);
			if (data == null)
				continue;
			System.out.println(sym.getName());
			if (sym.getName().startsWith("DAT_"))
				skip += 1;
			else {
				if (skip > 0 && lastAddr != null) {
					skip = 0;
					if (addr.getAddressSpace().equals(lastAddr.getAddressSpace())) {
						long gap = addr.subtract(lastAddr) - Integer.BYTES;
						if (gap > 0 && gap <= Integer.MAX_VALUE)
							datasize.put(lastAddr, (int) gap);
					}
				}
				lastAddr = addr;
			}
		}

		for (Address addr : datasize.keySet()) {
			int size = datasize.get(addr);
			DebugUtil.print("change size at " + addr.toString() + " to " + size);
			DataType dt = BuiltInDataTypeManager.getDataTypeManager().getDataType("/undefined4");
			CreateArrayCmd cmd = new CreateArrayCmd(addr, size / 4, dt, currentProgram.getDefaultPointerSize());
			cmd.applyTo(currentProgram);
		}
		return;
	}

	public String toString(PcodeOp p, Language l) {
		String s;
		if (p.getOutput() != null)
			s = toString(p.getOutput(), l);
		else
			s = " ";
		s += " " + p.getMnemonic() + " ";
		for (int i = 0; i < p.getNumInputs(); i++) {
			if (p.getInput(i) == null) {
				s += "null";
			} else {
				s += toString(p.getInput(i), l);
			}

			if (i < p.getNumInputs() - 1)
				s += " , ";
		}
		return s;
	}

	public String toString(Varnode v, Language language) {
		String varName = "";
		if (v.isAddress() || v.isRegister()) {
			Register reg = language.getRegister(v.getAddress(), v.getSize());
			if (reg != null) {
				varName = reg.getName();
				varName += '_' + String.valueOf(v.hashCode());
				return varName;
			}
		}
		if (v.isUnique()) {
			varName = "u_" + Long.toHexString(v.getOffset()) + ":" + v.getSize();
		} else if (v.isConstant()) {
			varName = "0x" + Long.toHexString(v.getOffset());
		} else {
			varName = "A_" + v.getAddress() + ":" + v.getSize();
		}
		varName += '_' + String.valueOf(v.hashCode());
		return varName;
	}

}
