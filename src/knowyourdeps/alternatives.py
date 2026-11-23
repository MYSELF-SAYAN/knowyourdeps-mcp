"""Alternative package suggester."""

import httpx

from knowyourdeps.models import AlternativePackage, SuggestAlternativesInput
from knowyourdeps.providers.npm import search_npm_alternatives
from knowyourdeps.providers.pypi import search_pypi_alternatives


async def get_alternatives(
    client: httpx.AsyncClient,
    input_data: SuggestAlternativesInput,
) -> list[AlternativePackage]:
    """Suggest safer, modern drop-in alternatives for a target package."""
    if input_data.ecosystem == "npm":
        return await search_npm_alternatives(client, input_data.name, limit=input_data.limit)
    else:
        return await search_pypi_alternatives(client, input_data.name, limit=input_data.limit)
