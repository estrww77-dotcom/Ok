import { Router, type IRouter } from "express";
import healthRouter from "./health";
import scansRouter from "./scans";
import attacksRouter from "./attacks";

const router: IRouter = Router();

router.use(healthRouter);
router.use(scansRouter);
router.use(attacksRouter);

export default router;
