import com.android.tools.smali.dexlib2.DexFileFactory;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Field;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.TryBlock;
import com.android.tools.smali.dexlib2.iface.ExceptionHandler;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.SwitchPayload;
import com.android.tools.smali.dexlib2.iface.instruction.NarrowLiteralInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.WideLiteralInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.OffsetInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.SwitchElement;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.TwoRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.ThreeRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.formats.ArrayPayload;
import com.android.tools.smali.dexlib2.iface.debug.DebugItem;
import com.android.tools.smali.dexlib2.iface.debug.LineNumber;
import com.android.tools.smali.dexlib2.iface.debug.StartLocal;
import com.android.tools.smali.dexlib2.iface.reference.Reference;
import com.android.tools.smali.dexlib2.util.ReferenceUtil;

import java.io.File;
import java.io.PrintWriter;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

/**
 * Reference dumper: prints a canonical, line oriented description of a DEX file
 * using the Google-maintained dexlib2 implementation (compiled from source).
 *
 * Output format (one record per line, tab separated, keeping it simple to diff):
 *
 *   HEADER <version> <classCount> <methodCount> <fieldCount> <stringCount>
 *   CLASS <type> <accessFlags> <superclass> <interfaces...>
 *   FIELD <class> <name> <type> <accessFlags>
 *   METHOD <class> <name> <params> <returnType> <accessFlags> <registers>
 *   INSN <opcodeNumber> <operands...>
 *   TRY <start> <end> <handlerType> <handlerAddr>
 *   DEBUG <type> <codeAddress> <payload>
 *
 * Usage: java RefDump <dex-file> [--full]
 */
public class RefDump {
    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.err.println("usage: RefDump <dex> [--full]");
            System.exit(2);
        }
        boolean full = args.length > 1 && args[1].equals("--full");
        DexBackedDexFile dex = DexFileFactory.loadDexFile(new File(args[0]), Opcodes.forApi(29));
        PrintWriter out = new PrintWriter(System.out);

        int methodCount = 0;
        int fieldCount = 0;
        for (ClassDef cls : dex.getClasses()) {
            for (Method m : cls.getMethods()) {
                methodCount++;
            }
            for (Field f : cls.getFields()) {
                fieldCount++;
            }
        }
        out.println("HEADER"
                + " api=" + dex.getOpcodes().api
                + " classes=" + dex.getClasses().size()
                + " methods=" + methodCount
                + " fields=" + fieldCount
                + " strings=" + dex.getStringSection().size()
                + " types=" + dex.getTypeSection().size()
                + " protos=" + dex.getProtoSection().size()
                + " fileSize=" + dex.getFileSize());

        for (ClassDef classDef : dex.getClasses()) {
            out.println("CLASS\t" + classDef.getType()
                    + "\t" + classDef.getAccessFlags()
                    + "\t" + classDef.getSuperclass()
                    + "\t" + classDef.getSourceFile()
                    + "\t" + join(classDef.getInterfaces()));

            for (Field field : classDef.getFields()) {
                out.println("FIELD\t" + field.getDefiningClass()
                        + "\t" + field.getName()
                        + "\t" + field.getType()
                        + "\t" + field.getAccessFlags()
                        + "\t" + field.getInitialValue());
            }

            for (Method method : classDef.getMethods()) {
                MethodImplementation impl = method.getImplementation();
                out.println("METHOD\t" + method.getDefiningClass()
                        + "\t" + method.getName()
                        + "\t" + join(method.getParameterTypes())
                        + "\t" + method.getReturnType()
                        + "\t" + method.getAccessFlags()
                        + "\t" + (impl == null ? "-" : String.valueOf(impl.getRegisterCount())));
                if (impl == null || !full) {
                    continue;
                }
                int address = 0;
                for (Instruction insn : impl.getInstructions()) {
                    out.println("INSN\t" + address + "\t" + describe(insn));
                    address += insn.getCodeUnits();
                }
                for (TryBlock<? extends ExceptionHandler> tryBlock : impl.getTryBlocks()) {
                    for (ExceptionHandler handler : tryBlock.getExceptionHandlers()) {
                        out.println("TRY\t" + tryBlock.getStartCodeAddress()
                                + "\t" + tryBlock.getCodeUnitCount()
                                + "\t" + (handler.getExceptionType() == null ? "*" : handler.getExceptionType())
                                + "\t" + handler.getHandlerCodeAddress());
                    }
                }
                for (DebugItem item : impl.getDebugItems()) {
                    out.println("DEBUG\t" + item.getClass().getSimpleName()
                            + "\t" + item.getCodeAddress()
                            + "\t" + describeDebug(item));
                }
            }
        }
        out.flush();
    }

    private static String describeDebug(DebugItem item) {
        if (item instanceof LineNumber) {
            return String.valueOf(((LineNumber) item).getLineNumber());
        }
        if (item instanceof StartLocal) {
            StartLocal local = (StartLocal) item;
            return local.getRegister() + "|" + local.getName() + "|" + local.getType() + "|" + local.getSignature();
        }
        return "";
    }

    private static String describe(Instruction insn) {
        StringBuilder sb = new StringBuilder();
        sb.append(insn.getOpcode().name).append('(').append(insn.getOpcode().format).append(')');
        sb.append('\t').append(insn.getCodeUnits());

        Opcode opcode = insn.getOpcode();
        if (insn instanceof RegisterRangeInstruction) {
            RegisterRangeInstruction r = (RegisterRangeInstruction) insn;
            sb.append("\tstart=").append(r.getStartRegister()).append("\tcount=").append(r.getRegisterCount());
        } else if (insn instanceof FiveRegisterInstruction) {
            FiveRegisterInstruction r = (FiveRegisterInstruction) insn;
            sb.append("\tcount=").append(r.getRegisterCount());
            int[] regs = {r.getRegisterC(), r.getRegisterD(), r.getRegisterE(), r.getRegisterF(), r.getRegisterG()};
            for (int i = 0; i < r.getRegisterCount() && i < 5; i++) {
                sb.append("\tr").append(i).append('=').append(regs[i]);
            }
        } else if (insn instanceof OneRegisterInstruction) {
            sb.append("\tA=").append(((OneRegisterInstruction) insn).getRegisterA());
            if (insn instanceof TwoRegisterInstruction) {
                sb.append("\tB=").append(((TwoRegisterInstruction) insn).getRegisterB());
            }
            if (insn instanceof ThreeRegisterInstruction) {
                sb.append("\tC=").append(((ThreeRegisterInstruction) insn).getRegisterC());
            }
        }

        if (insn instanceof OffsetInstruction) {
            sb.append("\toffset=").append(((OffsetInstruction) insn).getCodeOffset());
        }
        if (insn instanceof NarrowLiteralInstruction) {
            sb.append("\tlit=").append(((NarrowLiteralInstruction) insn).getNarrowLiteral());
        } else if (insn instanceof WideLiteralInstruction) {
            sb.append("\tlit=").append(((WideLiteralInstruction) insn).getWideLiteral());
        }
        if (insn instanceof ReferenceInstruction) {
            Reference ref = ((ReferenceInstruction) insn).getReference();
            sb.append("\tref=").append(ref == null ? "null" : ReferenceUtil.getReferenceString(ref));
        }
        if (insn instanceof SwitchPayload) {
            SwitchPayload payload = (SwitchPayload) insn;
            sb.append("\telements=").append(payload.getSwitchElements().size());
            for (SwitchElement element : payload.getSwitchElements()) {
                sb.append(' ').append(element.getKey()).append(':').append(element.getOffset());
            }
        }
        if (insn instanceof ArrayPayload) {
            ArrayPayload payload = (ArrayPayload) insn;
            sb.append("\twidth=").append(payload.getElementWidth()).append("\tvalues=");
            for (Number number : payload.getArrayElements()) {
                sb.append(number).append(',');
            }
        }
        return sb.toString();
    }

    private static String join(Iterable<?> values) {
        StringBuilder sb = new StringBuilder();
        boolean first = true;
        for (Object value : values) {
            if (!first) {
                sb.append(',');
            }
            sb.append(value);
            first = false;
        }
        return sb.toString();
    }
}
