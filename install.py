#!/usr/bin/env python3
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/'sources'))
from integration_install import main
raise SystemExit(main())
