"""Tools LOCALES: capacidades que viven en el proceso de la app.

Las tools de los agentes vienen de los servidores MCP (``graph/mcp_client``)
y así debe seguir siendo para todo lo que pueda aislarse en un contenedor
propio. Aquí van solo las que necesitan el proceso de la app —hoy,
``run_python``, que lanza el sandbox de ejecución de código— y pasan por
el MISMO policy engine que las MCP: hay que concederlas en
``policies.yaml`` (``local_tools`` del agente) y, además, cada una tiene
su propio interruptor (``AM_SANDBOX_ENABLED`` para ``run_python``).
"""
