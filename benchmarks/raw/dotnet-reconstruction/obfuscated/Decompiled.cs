using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using 1{A3F1D733-93D4-49A1-98D5-88D9301D5EF1};
using <PrivateImplementationDetails>{A3F1D733-93D4-49A1-98D5-88D9301D5EF1};

[assembly: CompilationRelaxations(8)]
[assembly: RuntimeCompatibility(WrapNonExceptionThrows = true)]
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
[assembly: TargetFramework(".NETCoreApp,Version=v10.0", FrameworkDisplayName = ".NET 10.0")]
[assembly: AssemblyCompany("Nrea.Demo")]
[assembly: AssemblyConfiguration("Release")]
[assembly: AssemblyFileVersion("1.0.0.0")]
[assembly: AssemblyInformationalVersion("1.0.0+be39afe0e21b7a3e3e197ae5286387e65c250a8b")]
[assembly: AssemblyProduct("Nrea.Demo")]
[assembly: AssemblyTitle("Nrea.Demo")]
[assembly: AssemblyVersion("1.0.0.0")]
[module: RefSafetyRules(11)]
[module: SuppressIldasm]
namespace A
{
	public static class A
	{
		public static int A(string[] P_0)
		{
			if (P_0.Length != 0 && P_0[0] == 1A813A3A-294F-4520-B13A-008D27242521.A())
			{
				return C.A();
			}
			bool flag = P_0.Length != 0;
			bool flag2 = flag;
			if (flag2)
			{
				string text = P_0[0];
				bool flag3 = ((text == 1A813A3A-294F-4520-B13A-008D27242521.a() || text == 1A813A3A-294F-4520-B13A-008D27242521.B()) ? true : false);
				flag2 = flag3;
			}
			if (flag2)
			{
				Console.WriteLine(1A813A3A-294F-4520-B13A-008D27242521.b());
				return 0;
			}
			string text2 = A(P_0, 1A813A3A-294F-4520-B13A-008D27242521.C()) ?? 1A813A3A-294F-4520-B13A-008D27242521.c();
			int num = (int.TryParse(A(P_0, 1A813A3A-294F-4520-B13A-008D27242521.D()), out var result) ? result : 12);
			bool flag4 = a(P_0, 1A813A3A-294F-4520-B13A-008D27242521.d());
			bool flag5 = a(P_0, 1A813A3A-294F-4520-B13A-008D27242521.E());
			a a2 = B.A(num, text2, flag4, flag5);
			string text3 = b.A(text2, num);
			Console.WriteLine(1A813A3A-294F-4520-B13A-008D27242521.e());
			DefaultInterpolatedStringHandler defaultInterpolatedStringHandler = new DefaultInterpolatedStringHandler(29, 4);
			defaultInterpolatedStringHandler.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.F());
			defaultInterpolatedStringHandler.AppendFormatted(text2);
			defaultInterpolatedStringHandler.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.f());
			defaultInterpolatedStringHandler.AppendFormatted(num);
			defaultInterpolatedStringHandler.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.G());
			defaultInterpolatedStringHandler.AppendFormatted(flag4);
			defaultInterpolatedStringHandler.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.g());
			defaultInterpolatedStringHandler.AppendFormatted(flag5);
			Console.WriteLine(defaultInterpolatedStringHandler.ToStringAndClear());
			DefaultInterpolatedStringHandler defaultInterpolatedStringHandler2 = new DefaultInterpolatedStringHandler(15, 1);
			defaultInterpolatedStringHandler2.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.H());
			defaultInterpolatedStringHandler2.AppendFormatted(a2.A());
			Console.WriteLine(defaultInterpolatedStringHandler2.ToStringAndClear());
			DefaultInterpolatedStringHandler defaultInterpolatedStringHandler3 = new DefaultInterpolatedStringHandler(18, 1);
			defaultInterpolatedStringHandler3.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.h());
			defaultInterpolatedStringHandler3.AppendFormatted(a2.a());
			Console.WriteLine(defaultInterpolatedStringHandler3.ToStringAndClear());
			DefaultInterpolatedStringHandler defaultInterpolatedStringHandler4 = new DefaultInterpolatedStringHandler(15, 1);
			defaultInterpolatedStringHandler4.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.I());
			defaultInterpolatedStringHandler4.AppendFormatted(a2.B());
			Console.WriteLine(defaultInterpolatedStringHandler4.ToStringAndClear());
			DefaultInterpolatedStringHandler defaultInterpolatedStringHandler5 = new DefaultInterpolatedStringHandler(12, 1);
			defaultInterpolatedStringHandler5.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.i());
			defaultInterpolatedStringHandler5.AppendFormatted(a2.b());
			Console.WriteLine(defaultInterpolatedStringHandler5.ToStringAndClear());
			DefaultInterpolatedStringHandler defaultInterpolatedStringHandler6 = new DefaultInterpolatedStringHandler(21, 1);
			defaultInterpolatedStringHandler6.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.J());
			defaultInterpolatedStringHandler6.AppendFormatted(b.A(text2, 1A813A3A-294F-4520-B13A-008D27242521.j()));
			Console.WriteLine(defaultInterpolatedStringHandler6.ToStringAndClear());
			DefaultInterpolatedStringHandler defaultInterpolatedStringHandler7 = new DefaultInterpolatedStringHandler(25, 1);
			defaultInterpolatedStringHandler7.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.K());
			defaultInterpolatedStringHandler7.AppendFormatted(b.A(text2, 1A813A3A-294F-4520-B13A-008D27242521.k()));
			Console.WriteLine(defaultInterpolatedStringHandler7.ToStringAndClear());
			Console.WriteLine(1A813A3A-294F-4520-B13A-008D27242521.L() + text3);
			return 0;
		}

		private static string? A(string[] P_0, string P_1)
		{
			for (int i = 0; i < P_0.Length - 1; i++)
			{
				if (P_0[i] == P_1)
				{
					return P_0[i + 1];
				}
			}
			return null;
		}

		private static bool a(string[] P_0, string P_1)
		{
			return Array.IndexOf(P_0, P_1) >= 0;
		}
	}
	public readonly struct a(int P_0, int P_1, int P_2, int P_3) : IEquatable<a>
	{
		[CompilerGenerated]
		private readonly int m_A = P_0;

		[CompilerGenerated]
		private readonly int m_a = P_1;

		[CompilerGenerated]
		private readonly int m_B = P_2;

		[CompilerGenerated]
		private readonly int m_b = P_3;

		[SpecialName]
		[CompilerGenerated]
		public int A()
		{
			return this.m_A;
		}

		[SpecialName]
		[CompilerGenerated]
		public void A(int P_0)
		{
			this.m_A = P_0;
		}

		[SpecialName]
		[CompilerGenerated]
		public int a()
		{
			return this.m_a;
		}

		[SpecialName]
		[CompilerGenerated]
		public void a(int P_0)
		{
			this.m_a = P_0;
		}

		[SpecialName]
		[CompilerGenerated]
		public int B()
		{
			return this.m_B;
		}

		[SpecialName]
		[CompilerGenerated]
		public void B(int P_0)
		{
			this.m_B = P_0;
		}

		[SpecialName]
		[CompilerGenerated]
		public int b()
		{
			return this.m_b;
		}

		[SpecialName]
		[CompilerGenerated]
		public void b(int P_0)
		{
			this.m_b = P_0;
		}

		[CompilerGenerated]
		public override string ToString()
		{
			StringBuilder stringBuilder = new StringBuilder();
			stringBuilder.Append(1A813A3A-294F-4520-B13A-008D27242521.l());
			stringBuilder.Append(1A813A3A-294F-4520-B13A-008D27242521.M());
			if (A(stringBuilder))
			{
				stringBuilder.Append(' ');
			}
			stringBuilder.Append('}');
			return stringBuilder.ToString();
		}

		[CompilerGenerated]
		private bool A(StringBuilder P_0)
		{
			P_0.Append(1A813A3A-294F-4520-B13A-008D27242521.m());
			P_0.Append(A().ToString());
			P_0.Append(1A813A3A-294F-4520-B13A-008D27242521.N());
			P_0.Append(a().ToString());
			P_0.Append(1A813A3A-294F-4520-B13A-008D27242521.n());
			P_0.Append(B().ToString());
			P_0.Append(1A813A3A-294F-4520-B13A-008D27242521.O());
			P_0.Append(b().ToString());
			return true;
		}

		[CompilerGenerated]
		public static bool operator !=(a P_0, a P_1)
		{
			return !(P_0 == P_1);
		}

		[CompilerGenerated]
		public static bool operator ==(a P_0, a P_1)
		{
			return P_0.Equals(P_1);
		}

		[CompilerGenerated]
		public override int GetHashCode()
		{
			return ((EqualityComparer<int>.Default.GetHashCode(this.m_A) * -1521134295 + EqualityComparer<int>.Default.GetHashCode(this.m_a)) * -1521134295 + EqualityComparer<int>.Default.GetHashCode(this.m_B)) * -1521134295 + EqualityComparer<int>.Default.GetHashCode(this.m_b);
		}

		[CompilerGenerated]
		public override bool Equals(object P_0)
		{
			if (P_0 is a)
			{
				return Equals((a)P_0);
			}
			return false;
		}

		[CompilerGenerated]
		public bool Equals(a P_0)
		{
			if (EqualityComparer<int>.Default.Equals(this.m_A, P_0.m_A) && EqualityComparer<int>.Default.Equals(this.m_a, P_0.m_a) && EqualityComparer<int>.Default.Equals(this.m_B, P_0.m_B))
			{
				return EqualityComparer<int>.Default.Equals(this.m_b, P_0.m_b);
			}
			return false;
		}

		[CompilerGenerated]
		public void A(out int P_0, out int P_1, out int P_2, out int P_3)
		{
			P_0 = A();
			P_1 = a();
			P_2 = B();
			P_3 = b();
		}
	}
	public static class B
	{
		public const int A = 4900;

		public const int a = 10;

		public const int B = 25;

		public const int b = 800;

		public const int C = 1500;

		public const int c = 400;

		public const int D = 500;

		public const int d = 2200;

		public static a A(int P_0, string P_1, bool P_2, bool P_3)
		{
			if (P_0 < 1)
			{
				throw new ArgumentOutOfRangeException(1A813A3A-294F-4520-B13A-008D27242521.o(), 1A813A3A-294F-4520-B13A-008D27242521.P());
			}
			int num = P_0 * 4900;
			int num2 = A(P_0);
			if (P_3)
			{
				num2 += 400;
			}
			if (P_2)
			{
				num2 += 500;
			}
			num2 = Math.Min(num2, 2200);
			int num3 = (int)Math.Round((decimal)num * ((decimal)num2 / 10000m), 0, MidpointRounding.AwayFromZero);
			int num4 = num - num3;
			return new a(num, num2, num3, num4);
		}

		public static int A(int P_0)
		{
			if (P_0 >= 25)
			{
				return 1500;
			}
			if (P_0 >= 10)
			{
				return 800;
			}
			return 0;
		}
	}
	public static class b
	{
		private static readonly Dictionary<string, int> m_A;

		private static readonly Dictionary<string, int> a;

		public static bool A(string P_0, string P_1)
		{
			if (b.m_A.TryGetValue(P_0, out var value) && a.TryGetValue(P_1, out var value2))
			{
				return value >= value2;
			}
			return false;
		}

		public static string A(string P_0, int P_1)
		{
			Encoding uTF = Encoding.UTF8;
			DefaultInterpolatedStringHandler defaultInterpolatedStringHandler = new DefaultInterpolatedStringHandler(1, 2);
			defaultInterpolatedStringHandler.AppendFormatted(P_0);
			defaultInterpolatedStringHandler.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.p());
			defaultInterpolatedStringHandler.AppendFormatted(P_1);
			byte[] bytes = uTF.GetBytes(defaultInterpolatedStringHandler.ToStringAndClear());
			uint num = 2166136261u;
			byte[] array = bytes;
			foreach (byte b2 in array)
			{
				num ^= b2;
				num *= 16777619;
			}
			return num.ToString(1A813A3A-294F-4520-B13A-008D27242521.Q());
		}

		static b()
		{
			b.m_A = new Dictionary<string, int>(StringComparer.Ordinal)
			{
				[1A813A3A-294F-4520-B13A-008D27242521.q()] = 0,
				[1A813A3A-294F-4520-B13A-008D27242521.c()] = 1,
				[1A813A3A-294F-4520-B13A-008D27242521.R()] = 2
			};
			a = new Dictionary<string, int>(StringComparer.Ordinal)
			{
				[1A813A3A-294F-4520-B13A-008D27242521.r()] = 0,
				[1A813A3A-294F-4520-B13A-008D27242521.k()] = 1,
				[1A813A3A-294F-4520-B13A-008D27242521.j()] = 2,
				[1A813A3A-294F-4520-B13A-008D27242521.S()] = 2
			};
		}
	}
	public static class C
	{
		private static int m_A;

		public static int A()
		{
			C.m_A = 0;
			A(1A813A3A-294F-4520-B13A-008D27242521.s(), B.A(12, 1A813A3A-294F-4520-B13A-008D27242521.c(), true, true), 58800, 1700, 9996, 48804);
			A(1A813A3A-294F-4520-B13A-008D27242521.T(), B.A(10, 1A813A3A-294F-4520-B13A-008D27242521.q(), false, false), 49000, 800, 3920, 45080);
			A(1A813A3A-294F-4520-B13A-008D27242521.t(), B.A(30, 1A813A3A-294F-4520-B13A-008D27242521.R(), true, true), 147000, 2200, 32340, 114660);
			A(1A813A3A-294F-4520-B13A-008D27242521.U(), B.A(3, 1A813A3A-294F-4520-B13A-008D27242521.c(), false, false), 14700, 0, 0, 14700);
			A(1A813A3A-294F-4520-B13A-008D27242521.u(), b.A(1A813A3A-294F-4520-B13A-008D27242521.q(), 1A813A3A-294F-4520-B13A-008D27242521.r()), true);
			A(1A813A3A-294F-4520-B13A-008D27242521.V(), b.A(1A813A3A-294F-4520-B13A-008D27242521.q(), 1A813A3A-294F-4520-B13A-008D27242521.k()), false);
			A(1A813A3A-294F-4520-B13A-008D27242521.v(), b.A(1A813A3A-294F-4520-B13A-008D27242521.c(), 1A813A3A-294F-4520-B13A-008D27242521.k()), true);
			A(1A813A3A-294F-4520-B13A-008D27242521.W(), b.A(1A813A3A-294F-4520-B13A-008D27242521.c(), 1A813A3A-294F-4520-B13A-008D27242521.j()), false);
			A(1A813A3A-294F-4520-B13A-008D27242521.w(), b.A(1A813A3A-294F-4520-B13A-008D27242521.R(), 1A813A3A-294F-4520-B13A-008D27242521.j()), true);
			A(1A813A3A-294F-4520-B13A-008D27242521.X(), b.A(1A813A3A-294F-4520-B13A-008D27242521.R(), 1A813A3A-294F-4520-B13A-008D27242521.x()), false);
			A(1A813A3A-294F-4520-B13A-008D27242521.Y(), b.A(1A813A3A-294F-4520-B13A-008D27242521.y(), 1A813A3A-294F-4520-B13A-008D27242521.r()), false);
			A(1A813A3A-294F-4520-B13A-008D27242521.Z(), b.A(1A813A3A-294F-4520-B13A-008D27242521.c(), 12), 1A813A3A-294F-4520-B13A-008D27242521.z());
			if (C.m_A == 0)
			{
				Console.WriteLine(1A813A3A-294F-4520-B13A-008D27242521.aA());
				return 0;
			}
			DefaultInterpolatedStringHandler defaultInterpolatedStringHandler = new DefaultInterpolatedStringHandler(33, 1);
			defaultInterpolatedStringHandler.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.aa());
			defaultInterpolatedStringHandler.AppendFormatted(C.m_A);
			defaultInterpolatedStringHandler.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.aB());
			Console.WriteLine(defaultInterpolatedStringHandler.ToStringAndClear());
			return 1;
		}

		private static void A(string P_0, a P_1, int P_2, int P_3, int P_4, int P_5)
		{
			A(P_0 + 1A813A3A-294F-4520-B13A-008D27242521.ab(), P_1.A(), P_2);
			A(P_0 + 1A813A3A-294F-4520-B13A-008D27242521.aC(), P_1.a(), P_3);
			A(P_0 + 1A813A3A-294F-4520-B13A-008D27242521.ac(), P_1.B(), P_4);
			A(P_0 + 1A813A3A-294F-4520-B13A-008D27242521.aD(), P_1.b(), P_5);
		}

		private static void A<T>(string P_0, T P_1, T P_2)
		{
			if (!EqualityComparer<T>.Default.Equals(P_1, P_2))
			{
				C.m_A++;
				DefaultInterpolatedStringHandler defaultInterpolatedStringHandler = new DefaultInterpolatedStringHandler(22, 3);
				defaultInterpolatedStringHandler.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.ad());
				defaultInterpolatedStringHandler.AppendFormatted(P_0);
				defaultInterpolatedStringHandler.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.aE());
				defaultInterpolatedStringHandler.AppendFormatted(P_2);
				defaultInterpolatedStringHandler.AppendLiteral(1A813A3A-294F-4520-B13A-008D27242521.ae());
				defaultInterpolatedStringHandler.AppendFormatted(P_1);
				Console.WriteLine(defaultInterpolatedStringHandler.ToStringAndClear());
			}
		}
	}
}
namespace 1{A3F1D733-93D4-49A1-98D5-88D9301D5EF1}
{
	[StructLayout(LayoutKind.Explicit, Pack = 1, Size = 846)]
	internal struct 2
	{
	}
}
namespace <PrivateImplementationDetails>{A3F1D733-93D4-49A1-98D5-88D9301D5EF1}
{
	[StructLayout(LayoutKind.Auto, CharSet = CharSet.Auto)]
	internal class 1A813A3A-294F-4520-B13A-008D27242521
	{
		internal static 2 3/* Not supported: data(87 86 DB CC C2 C9 81 D9 C7 D0 D4 8C 8B CF C1 C9 CA 96 D0 EC CD DE DB D8 88 93 FE C3 D3 D6 9A F1 EF E6 E7 A9 D5 A2 A1 FE E7 EF E6 AC F2 E2 F7 F1 C7 BB C3 B4 B3 EF F0 FC FC B3 AC E2 E2 F6 E6 E1 8F 99 94 99 9C 80 90 88 8C 97 85 93 96 95 8D 96 9F C5 A5 D9 A5 D2 D1 8E 97 92 84 82 D6 CB 9A CB 97 EB 93 E4 E3 AE A2 A3 B7 A2 AC 9C E6 9C E9 E8 B6 B4 A1 B8 B2 AB A5 80 FF FE A0 BD B7 B9 A4 A7 45 06 05 5A 4B 4E 58 5E 0F 0E 41 4F 48 52 45 49 17 16 54 56 47 5E 50 49 4B 7D 42 54 57 19 70 50 67 64 28 7A 77 61 78 65 67 77 69 62 26 76 71 6A 6E 7E 68 75 7F 71 21 3D 61 76 71 65 65 2A 34 74 04 05 1D 08 02 52 4C 01 0D 1A 01 0D 12 1E 59 16 0F 19 0C 16 0A 1E 10 22 11 16 1E 05 05 4A 10 1C 39 28 27 3C 20 3B 13 3F 23 37 25 1E 24 37 37 78 3E 32 2B 3A 31 2A 32 29 0D 30 35 3F 22 24 69 21 ... 846 bytes in total) */;

		internal static byte[] 4 = new byte[846]
		{
			135, 134, 219, 204, 194, 201, 129, 217, 199, 208,
			212, 140, 139, 207, 193, 201, 202, 150, 208, 236,
			205, 222, 219, 216, 136, 147, 254, 195, 211, 214,
			154, 241, 239, 230, 231, 169, 213, 162, 161, 254,
			231, 239, 230, 172, 242, 226, 247, 241, 199, 187,
			195, 180, 179, 239, 240, 252, 252, 179, 172, 226,
			226, 246, 230, 225, 143, 153, 148, 153, 156, 128,
			144, 136, 140, 151, 133, 147, 150, 149, 141, 150,
			159, 197, 165, 217, 165, 210, 209, 142, 151, 146,
			132, 130, 214, 203, 154, 203, 151, 235, 147, 228,
			227, 174, 162, 163, 183, 162, 172, 156, 230, 156,
			233, 232, 182, 180, 161, 184, 178, 171, 165, 128,
			255, 254, 160, 189, 183, 185, 164, 167, 69, 6,
			5, 90, 75, 78, 88, 94, 15, 14, 65, 79,
			72, 82, 69, 73, 23, 22, 84, 86, 71, 94,
			80, 73, 75, 125, 66, 84, 87, 25, 112, 80,
			103, 100, 40, 122, 119, 97, 120, 101, 103, 119,
			105, 98, 38, 118, 113, 106, 110, 126, 104, 117,
			127, 113, 33, 61, 97, 118, 113, 101, 101, 42,
			52, 116, 4, 5, 29, 8, 2, 82, 76, 1,
			13, 26, 1, 13, 18, 30, 89, 22, 15, 25,
			12, 22, 10, 30, 16, 34, 17, 22, 30, 5,
			5, 74, 16, 28, 57, 40, 39, 60, 32, 59,
			19, 63, 35, 55, 37, 30, 36, 55, 55, 120,
			62, 50, 43, 58, 49, 42, 50, 41, 13, 48,
			53, 63, 34, 36, 105, 33, 197, 223, 201, 197,
			241, 204, 201, 195, 214, 208, 157, 196, 200, 211,
			205, 209, 214, 222, 213, 220, 208, 203, 146, 206,
			193, 220, 158, 194, 215, 218, 216, 136, 249, 248,
			231, 167, 253, 238, 225, 225, 231, 237, 244, 232,
			242, 235, 225, 232, 255, 245, 236, 183, 255, 234,
			248, 244, 230, 189, 245, 233, 230, 248, 230, 225,
			215, 138, 157, 141, 135, 155, 194, 136, 154, 147,
			143, 147, 146, 129, 141, 139, 157, 158, 138, 137,
			140, 150, 146, 137, 207, 162, 133, 158, 130, 146,
			212, 142, 234, 152, 189, 171, 186, 160, 184, 172,
			174, 128, 165, 175, 178, 180, 228, 248, 250, 247,
			248, 157, 183, 172, 191, 178, 167, 189, 164, 131,
			183, 163, 177, 151, 90, 88, 8, 20, 14, 3,
			12, 105, 75, 80, 67, 78, 83, 73, 80, 102,
			95, 85, 76, 74, 30, 2, 28, 17, 18, 103,
			95, 69, 87, 91, 119, 80, 100, 127, 123, 41,
			51, 47, 127, 104, 99, 119, 115, 114, 99, 102,
			112, 118, 58, 118, 109, 106, 106, 63, 126, 120,
			50, 114, 100, 49, 122, 114, 117, 102, 30, 75,
			89, 83, 22, 87, 31, 25, 3, 17, 20, 4,
			20, 2, 10, 17, 31, 9, 8, 11, 23, 12,
			25, 13, 0, 26, 19, 24, 24, 16, 90, 16,
			36, 44, 33, 39, 43, 44, 57, 62, 54, 44,
			45, 111, 37, 40, 42, 49, 40, 58, 59, 45,
			45, 59, 57, 59, 51, 38, 60, 37, 118, 39,
			38, 58, 138, 202, 198, 199, 219, 206, 192, 141,
			206, 204, 217, 192, 202, 211, 221, 209, 211, 222,
			202, 139, 158, 209, 211, 157, 208, 220, 222, 196,
			197, 210, 199, 193, 227, 238, 250, 186, 174, 236,
			237, 253, 242, 230, 228, 242, 235, 230, 232, 233,
			186, 232, 253, 248, 234, 191, 255, 242, 231, 253,
			228, 226, 226, 246, 230, 225, 143, 153, 200, 153,
			156, 134, 143, 132, 140, 132, 206, 132, 136, 128,
			141, 139, 159, 136, 140, 152, 140, 139, 153, 143,
			210, 146, 133, 149, 159, 131, 218, 144, 178, 187,
			167, 187, 186, 191, 190, 162, 226, 162, 181, 165,
			175, 179, 234, 160, 162, 171, 183, 171, 170, 175,
			174, 178, 242, 160, 163, 190, 248, 164, 181, 184,
			70, 78, 70, 93, 75, 93, 92, 95, 75, 80,
			69, 1, 85, 84, 75, 11, 73, 90, 85, 85,
			75, 81, 87, 83, 93, 68, 94, 17, 80, 82,
			85, 65, 127, 121, 109, 109, 97, 106, 127, 35,
			108, 108, 116, 47, 99, 127, 109, 118, 110, 110,
			118, 114, 112, 112, 107, 115, 50, 99, 124, 112,
			120, 103, 120, 116, 30, 2, 6, 28, 3, 9,
			5, 3, 5, 6, 18, 17, 20, 14, 10, 17,
			90, 11, 10, 22, 68, 78, 78, 78, 16, 17,
			67, 19, 78, 69, 65, 6, 47, 39, 46, 100,
			58, 42, 63, 57, 120, 99, 16, 0, 21, 20,
			100, 109, 104, 111, 120, 58, 54, 58, 63, 54,
			33, 122, 35, 52, 58, 49, 121, 33, 207, 216,
			220, 147, 142, 233, 237, 228, 238, 131, 136, 129,
			192, 198, 205, 201, 211, 213, 223, 153, 221, 215,
			217, 222, 217, 192, 153, 145, 197, 194, 214, 193,
			229, 255, 233, 229, 174, 253, 237, 249, 231, 163,
			228, 232, 245, 228, 235, 240, 244, 239, 184, 237,
			241, 235, 253, 241, 212, 210, 217, 221, 182, 173,
			180, 240, 146, 155, 141, 138, 154, 138, 136, 205,
			206, 195, 135, 142, 146, 199
		};

		internal static string[] 5 = new string[62];

		private static string 6(int P_0, int P_1, int P_2)
		{
			string text = Encoding.UTF8.GetString(4, P_1, P_2);
			5[P_0] = text;
			return text;
		}

		public static string A()
		{
			return 5[0] ?? 6(0, 0, 11);
		}

		public static string a()
		{
			return 5[1] ?? 6(1, 11, 6);
		}

		public static string B()
		{
			return 5[2] ?? 6(2, 17, 2);
		}

		public static string b()
		{
			return 5[3] ?? 6(3, 19, 101);
		}

		public static string C()
		{
			return 5[4] ?? 6(4, 120, 6);
		}

		public static string c()
		{
			return 5[5] ?? 6(5, 126, 3);
		}

		public static string D()
		{
			return 5[6] ?? 6(6, 129, 7);
		}

		public static string d()
		{
			return 5[7] ?? 6(7, 136, 8);
		}

		public static string E()
		{
			return 5[8] ?? 6(8, 144, 9);
		}

		public static string e()
		{
			return 5[9] ?? 6(9, 153, 25);
		}

		public static string F()
		{
			return 5[10] ?? 6(10, 178, 5);
		}

		public static string f()
		{
			return 5[11] ?? 6(11, 183, 7);
		}

		public static string G()
		{
			return 5[12] ?? 6(12, 190, 8);
		}

		public static string g()
		{
			return 5[13] ?? 6(13, 198, 9);
		}

		public static string H()
		{
			return 5[14] ?? 6(14, 207, 15);
		}

		public static string h()
		{
			return 5[15] ?? 6(15, 222, 18);
		}

		public static string I()
		{
			return 5[16] ?? 6(16, 240, 15);
		}

		public static string i()
		{
			return 5[17] ?? 6(17, 255, 12);
		}

		public static string J()
		{
			return 5[18] ?? 6(18, 267, 21);
		}

		public static string j()
		{
			return 5[19] ?? 6(19, 288, 8);
		}

		public static string K()
		{
			return 5[20] ?? 6(20, 296, 25);
		}

		public static string k()
		{
			return 5[21] ?? 6(21, 321, 12);
		}

		public static string L()
		{
			return 5[22] ?? 6(22, 333, 12);
		}

		public static string l()
		{
			return 5[23] ?? 6(23, 345, 5);
		}

		public static string M()
		{
			return 5[24] ?? 6(24, 350, 3);
		}

		public static string m()
		{
			return 5[25] ?? 6(25, 353, 16);
		}

		public static string N()
		{
			return 5[26] ?? 6(26, 369, 20);
		}

		public static string n()
		{
			return 5[27] ?? 6(27, 389, 18);
		}

		public static string O()
		{
			return 5[28] ?? 6(28, 407, 15);
		}

		public static string o()
		{
			return 5[29] ?? 6(29, 422, 5);
		}

		public static string P()
		{
			return 5[30] ?? 6(30, 427, 24);
		}

		public static string p()
		{
			return 5[31] ?? 6(31, 451, 1);
		}

		public static string Q()
		{
			return 5[32] ?? 6(32, 452, 2);
		}

		public static string q()
		{
			return 5[33] ?? 6(33, 454, 7);
		}

		public static string R()
		{
			return 5[34] ?? 6(34, 461, 10);
		}

		public static string r()
		{
			return 5[35] ?? 6(35, 471, 14);
		}

		public static string S()
		{
			return 5[36] ?? 6(36, 485, 16);
		}

		public static string s()
		{
			return 5[37] ?? 6(37, 501, 26);
		}

		public static string T()
		{
			return 5[38] ?? 6(38, 527, 16);
		}

		public static string t()
		{
			return 5[39] ?? 6(39, 543, 12);
		}

		public static string U()
		{
			return 5[40] ?? 6(40, 555, 16);
		}

		public static string u()
		{
			return 5[41] ?? 6(41, 571, 22);
		}

		public static string V()
		{
			return 5[42] ?? 6(42, 593, 20);
		}

		public static string v()
		{
			return 5[43] ?? 6(43, 613, 16);
		}

		public static string W()
		{
			return 5[44] ?? 6(44, 629, 12);
		}

		public static string w()
		{
			return 5[45] ?? 6(45, 641, 19);
		}

		public static string X()
		{
			return 5[46] ?? 6(46, 660, 15);
		}

		public static string x()
		{
			return 5[47] ?? 6(47, 675, 14);
		}

		public static string Y()
		{
			return 5[48] ?? 6(48, 689, 12);
		}

		public static string y()
		{
			return 5[49] ?? 6(49, 701, 8);
		}

		public static string Z()
		{
			return 5[50] ?? 6(50, 709, 18);
		}

		public static string z()
		{
			return 5[51] ?? 6(51, 727, 8);
		}

		public static string aA()
		{
			return 5[52] ?? 6(52, 735, 27);
		}

		public static string aa()
		{
			return 5[53] ?? 6(53, 762, 17);
		}

		public static string aB()
		{
			return 5[54] ?? 6(54, 779, 16);
		}

		public static string ab()
		{
			return 5[55] ?? 6(55, 795, 9);
		}

		public static string aC()
		{
			return 5[56] ?? 6(56, 804, 5);
		}

		public static string ac()
		{
			return 5[57] ?? 6(57, 809, 9);
		}

		public static string aD()
		{
			return 5[58] ?? 6(58, 818, 6);
		}

		public static string ad()
		{
			return 5[59] ?? 6(59, 824, 5);
		}

		public static string aE()
		{
			return 5[60] ?? 6(60, 829, 11);
		}

		public static string ae()
		{
			return 5[61] ?? 6(61, 840, 6);
		}

		static 1A813A3A-294F-4520-B13A-008D27242521()
		{
			for (int i = 0; i < 4.Length; i++)
			{
				4[i] = (byte)(4[i] ^ i ^ 0xAA);
			}
		}
	}
}
