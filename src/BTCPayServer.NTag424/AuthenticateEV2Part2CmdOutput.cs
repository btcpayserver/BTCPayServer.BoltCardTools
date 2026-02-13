using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace BTCPayServer.NTag424;
public record AuthenticateEV2Part2CmdOutput(NTagCommand command, byte[] rndA, byte[] rndB);
