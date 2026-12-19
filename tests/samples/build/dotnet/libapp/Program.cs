using System;
using System.Text;
using Dexscope.TextKit;

namespace Dexscope.LibApp
{
    /// <summary>An application bundling the Dexscope.TextKit package: it uses most of it, not Roman.</summary>
    public static class Program
    {
        /// <summary>One line per name: its padded, reversed and escaped form and its checksums.</summary>
        public static string Summary(string[] names)
        {
            var output = new StringBuilder();
            var lengths = new IntRing(names.Length + 1);
            foreach (string name in names)
            {
                byte[] bytes = Encoding.UTF8.GetBytes(name);
                lengths.Push(name.Length);
                output.Append(Text.PadLeft(Escaper.Json(Text.Reverse(name)), 16, ' '))
                    .Append(' ').Append(Checksums.Adler32(bytes))
                    .Append(' ').Append(Checksums.Crc8(bytes))
                    .Append(' ').Append(Text.Shift(name, 3))
                    .Append(' ').Append(Text.CountVowels(name))
                    .Append('\n');
            }
            return output.Append(lengths.Sum()).Append('/').Append(lengths.Count).ToString();
        }

        public static void Main(string[] args)
        {
            Console.WriteLine(Summary(args.Length > 0 ? args : new[] { "textkit" }));
        }
    }
}
