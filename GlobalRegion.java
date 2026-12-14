import java.io.BufferedWriter;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.math.BigInteger;
import java.util.HashMap;
import java.util.HashSet;
import java.util.TreeSet;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.Array;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;


public class GlobalRegion extends Graph{
	private static int boundedFieldOffset(long offset) {
		return offset < Integer.MIN_VALUE || offset > Integer.MAX_VALUE
				? IndirectCallTargetResolving.TOP_FIELD : (int) offset;
	}
	private HashMap<Address, Cell> regionPtrMap;
	private HashMap<Address, Integer> regionSize;
	private Program currentProgram;
	public static String dumpPath = System.getProperty("user.home") + "/spec2006x86/O2_g3_out/globalregion.txt";	

	public GlobalRegion(Program currentProgram, HashMap<Function, Graph> allLocalGraphs, HashMap<Address, HashSet<Cell>> allMemAccessInstrMap) {
		this.regionPtrMap = new HashMap<Address, Cell>();
		this.regionSize = new HashMap<Address, Integer>();
		this.allLocalGraphs = allLocalGraphs;
		this.memAccessInstrMap = allMemAccessInstrMap;
		this.currentProgram = currentProgram;
		this.initRegionPtr();
		this.dumpGlobalRegion();
	}
	
	public Program getCurrentProgram() {
		return currentProgram;
	}

	public void setCurrentProgram(Program currentProgram) {
		this.currentProgram = currentProgram;
	}
	
	public GlobalRegion getAllGlobals() {
		return this;
	}
	
	private void dumpGlobalRegion() {
		BufferedWriter out;
		try {
			out = new BufferedWriter(
					new OutputStreamWriter(new FileOutputStream(GlobalRegion.dumpPath)));
			TreeSet<Address> sortedAddrs = new TreeSet<>(regionPtrMap.keySet());
			for (Address addr : sortedAddrs) {
				int size = regionSize.get(addr);
				out.write(Long.toHexString(addr.getOffset()) + ", " + Integer.toString(size));
				out.newLine();
			}
			out.close();
		} catch (Exception e) {
			// TODO Auto-generated catch block
			e.printStackTrace();
		}
	}
	
	/**
	 * Init the global region using Ghidra's global symbols
	 */
	private void initRegionPtr() {
		SymbolTable symtab = currentProgram.getSymbolTable();
		MemoryBlock mem = currentProgram.getMemory().getBlock(".data");
		MemoryBlock romem = currentProgram.getMemory().getBlock(".rodata");
		MemoryBlock bssmem = currentProgram.getMemory().getBlock(".bss");
        SymbolIterator symiter = symtab.getAllSymbols(true);
        
        while (symiter.hasNext()) {
        	Symbol sym = symiter.next();
            Address addr = sym.getAddress();
            if ((mem == null || !mem.contains(addr))
					&& (bssmem == null || !bssmem.contains(addr))
					&& (romem == null || !romem.contains(addr)))
                continue;
            Data data = this.currentProgram.getListing().getDataAt(addr);
            if (data == null)
                continue;
            if (regionPtrMap.containsKey(addr))
            	continue;
            DSNode baseNode = new DSNode(addr, this);
			Cell baseCell = new Cell(baseNode, 0);
			HashSet<Address> visited = new HashSet<Address>();
			if (loadGlobalVariableToMem(addr, baseCell, visited)) {
				baseCell.addPointers(addr);
				baseNode.addLocations(new Pair<String, Long>("G", addr.getOffset()));
				regionPtrMap.put(addr, baseCell);
				baseCell.getGlobalAddrs().add(addr);
			}
        }
	}
	
	public boolean contains(Address s) {
		if (regionPtrMap.containsKey(s))
			return true;
		return false;
	}
	
	public boolean containsMem(Address s) {
		if (!regionPtrMap.containsKey(s))
			return false;
		if (regionPtrMap.get(s).getOutEdges() == null)
			return false;
		return true;
	}

	public Cell getGlobalPtr(Address s) {
		return regionPtrMap.get(s);
	}
	
	public HashMap<Address, Cell> getGlobalPtr() {
		return regionPtrMap;
	}

	public void setGlobalPtr(Address s, Cell c) {
		this.regionPtrMap.put(s, c);
	}
	
	public Cell findPtr(Address s) {
		if (s == null)
			return null;
		if (contains(s))
			return regionPtrMap.get(s);
		for (Address start : regionSize.keySet()) {
			if (!s.getAddressSpace().equals(start.getAddressSpace()))
				continue;
			int size = regionSize.get(start);
			int a = s.compareTo(start);
			if (a >= 0) {
				long delta = s.subtract(start);
				if (delta < 0 || delta >= size || delta > Integer.MAX_VALUE)
					continue;
				Cell regionCell = regionPtrMap.get(start);
				if (regionCell == null || regionCell.getParent() == null)
					continue;
				DSNode regionStart = regionCell.getParent();
				if (regionStart.getPossibleStride() != null)
					return regionStart.getOrCreateCell(IndirectCallTargetResolving.mod((int) delta, regionStart.getPossibleStride()));
				return regionStart.getOrCreateCell((int) delta);
			}
		}
		return null;
	}
	
	public Cell getGlobalMem(Address s) {
		Cell regionPtr = regionPtrMap.get(s);
		if (regionPtr != null && regionPtr.getOutEdges() != null)
			return regionPtr.getOutEdges();
		
		regionPtr = findPtr(s);
		if (regionPtr == null)
			return null;
		if (regionPtr.getOutEdges() != null)
			return regionPtr.getOutEdges();
		
		// if it is not loaded in the regionPtrMap, means it is a constant value currently
		// can be assigned as a pointer later
		DSNode nnode = new DSNode(s, this);
		Cell ncell = new Cell(nnode, 0);
		regionPtr.setOutEdges(ncell);
		return ncell;
	}
	
	/**
	 * load the value from maddr (only when it is not loaded before), and add it to
	 * GlobalRegion it will be called recursively since the loaded value could points
	 * to another data section it returns true if the current call loads some
	 * pointers, false if it does not we will not add the corresponding
	 * field if it does not load any pointers. We skipped the non-pointer field to save space.
	 * If such a field is used later, it will be created in getGlobalMem
	 * 
	 * @param maddr
	 * @param mem
	 * @param curProgram
	 * @param global
	 * @param graph
	 * @return
	 */
	public boolean loadGlobalVariableToMem(Address maddr, Cell mem, HashSet<Address> visited) {
		try {
			if (visited.contains(maddr))
				return true;
			
			visited.add(maddr);
			Data data = currentProgram.getListing().getDataAt(maddr);

			if (data == null || mem == null) {
				return false;
			}
			int dataSize = data.getDataType().getLength();
			mem.getParent().setSize(dataSize);
			regionSize.put(maddr, dataSize);
			if (data.hasStringValue() || data.isConstant()) {
				Cell out = mem.getOutEdges();
				if (out == null) {
					out = new Cell(new DSNode(maddr, this), 0);
					mem.setOutEdges(out);
				}
				out.getParent().setGlobal(true, maddr);
				
				if (data.hasStringValue()) {
					mem.getParent().setCharPointer(true);
					mem.getParent().setPossibleStride(1);
				} else {
					byte[] memcont = data.getBytes();
					String hex = bytesToHex(memcont);
					if (new BigInteger(hex, 16).longValue() != 0)
						out.getParent().setIsConstant(true);
				}
				
				return true;
			}
			MemoryBlock textBlock = currentProgram.getMemory().getBlock(".text");

			int pointerSize = currentProgram.getDefaultPointerSize();
			if (dataSize > pointerSize) {
				int datatypesize = data.getDataType().getLength();
				if (data.isArray()) {
					mem.getParent().setArray(true);
					Array arr = (Array) data.getDataType();
					if (arr.getDataType() instanceof Array) {
						datatypesize = ((Array) arr.getDataType()).getElementLength();
					} else		
						datatypesize = arr.getElementLength();
					// collapse and merge all cells into one, only global array has collapse
					if (datatypesize <= 4) {
						mem.getParent().setCollapsed(true);
						datatypesize = 4;
					}
					mem.getParent().setPossibleStride(datatypesize);
				}
				byte[] memcont = data.getBytes();
				for (int i = 0; i + pointerSize <= memcont.length; i += pointerSize) {
					Address newAddr = pointerFromBytes(memcont, i, pointerSize);
					if (newAddr == null)
						continue;
					Instruction instr = currentProgram.getListing().getInstructionAt(newAddr);

					boolean isText = textBlock != null && textBlock.contains(newAddr);
					// if the stored pointer points to an valid instruction
					if (instr != null) {
						IndirectCallTargetResolving.isFuncPointer(newAddr, currentProgram);
						Address curMAddr = maddr.add(i);
						Cell out = null;
						Cell memwithoffset = null;
						if (mem != null) {
							if (data.isArray()) {
								memwithoffset = mem.getParent()
									.getOrCreateCell(boundedFieldOffset((long) mem.getFieldOffset() + i % datatypesize));
								
							} else
				memwithoffset = mem.getParent().getOrCreateCell(boundedFieldOffset((long) mem.getFieldOffset() + i));
							out = memwithoffset.getOutEdges();
						}
						if (out == null) {
							out = new Cell(new DSNode(curMAddr, this), 0);
							if (memwithoffset != null)
								memwithoffset.setOutEdges(out);
						}
						out.getParent().setGlobal(true, curMAddr);
						out.getPossiblePointers().add(newAddr);

					} // if the stored pointer points to the data section
					else if (currentProgram.getListing().getDataAt(newAddr) != null && !isText) {
						Address curMAddr = maddr.add(i);
						Cell out = null;
						Cell memwithoffset = null;
						if (mem != null) {
							if (data.isArray()) {								
								memwithoffset = mem.getParent()
									.getOrCreateCell(boundedFieldOffset((long) mem.getFieldOffset() + i % datatypesize));

							} else
				memwithoffset = mem.getParent().getOrCreateCell(boundedFieldOffset((long) mem.getFieldOffset() + i));
							out = memwithoffset.getOutEdges();
						}

						if (regionPtrMap.containsKey(newAddr)) {
							Cell origin = regionPtrMap.get(newAddr);
							if (out != null) {
								origin.merge(out);
							}
							out = origin;
							out.getParent().setGlobal(true, curMAddr);
						} else {
							if (out == null || out.getParent() == null) {
								out = new Cell(new DSNode(curMAddr, this), 0);
								if (memwithoffset != null)
									memwithoffset.setOutEdges(out);
							}
							out.getParent().setGlobal(true, curMAddr);
							// load mem recursively	
							if (loadGlobalVariableToMem(newAddr, out, visited)) {
								out.addPointers(newAddr);
								out.getParent().addLocations(new Pair<String, Long>("G", newAddr.getOffset()));
								regionPtrMap.put(newAddr, out);
								out.getGlobalAddrs().add(newAddr);
							}
						}
					}
				}
				return true;
			}

			// A value smaller than the architecture's pointer width cannot be a pointer.
			if (dataSize < pointerSize)
				return false;
			byte[] memcont = data.getBytes();
			Address newAddr = pointerFromBytes(memcont, 0, Math.min(pointerSize, memcont.length));
			if (newAddr == null)
				return false;
			Instruction instr = currentProgram.getListing().getInstructionAt(newAddr);
			boolean isText = textBlock != null && textBlock.contains(newAddr);
			if (instr != null) {
				IndirectCallTargetResolving.isFuncPointer(newAddr, currentProgram);
				Cell out = null;
				if (mem != null)
					out = mem.getOutEdges();
				if (out == null) {
					out = new Cell(new DSNode(maddr, this), 0);
					if (mem != null)
						mem.setOutEdges(out);
				}
				
				out.addPointers(newAddr);
				return true;
			}
			if (isText)
				return false;
			Cell out = null;
			if (mem != null) {
				out = mem.getOutEdges();
			}
			
			if (currentProgram.getListing().getDataAt(newAddr) != null) {
				if (regionPtrMap.containsKey(newAddr)) {
					Cell origin = regionPtrMap.get(newAddr);
					if (out != null) {
						origin.merge(out);
					}
					out = origin;
				} else {
					if (out == null || out.getParent() == null) {
						out = new Cell(new DSNode(maddr, this), 0);
						if (mem != null)
							mem.setOutEdges(out);
					}
					// load mem recursively	
					if (loadGlobalVariableToMem(newAddr, out, visited)) {
						out.addPointers(newAddr);
						out.getParent().addLocations(new Pair<String, Long>("G", newAddr.getOffset()));
						regionPtrMap.put(newAddr, out);
						out.getGlobalAddrs().add(newAddr);
					}
				}
			}

			return true;

		} catch (MemoryAccessException e) {
			// TODO Auto-generated catch block
//			e.printStackTrace();
		}
		return true;
	}
	
	public String bytesToHex(byte[] bytes) {
		char[] HEX_ARRAY = "0123456789abcdef".toCharArray();
		char[] hexChars = new char[bytes.length * 2];
		boolean littleEndian = !currentProgram.getLanguage().isBigEndian();
		for (int j = 0; j < bytes.length; j++) {
			int v = bytes[j] & 0xFF;
			int i = littleEndian ? bytes.length - j - 1 : j;
			hexChars[i * 2] = HEX_ARRAY[v >>> 4];
			hexChars[i * 2 + 1] = HEX_ARRAY[v & 0x0f];
		}

		return new String(hexChars);
	}

	private Address pointerFromBytes(byte[] bytes, int offset, int length) {
		if (length <= 0 || length > Long.BYTES || offset < 0 || offset + length > bytes.length)
			return null;
		byte[] pointerBytes = new byte[length];
		System.arraycopy(bytes, offset, pointerBytes, 0, length);
		long value = new BigInteger(bytesToHex(pointerBytes), 16).longValue();
		return IndirectCallTargetResolving.toDefaultAddress(currentProgram, value);
	}
	
}
